#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-all}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

case "$MODE" in
  all)
    CARGO_FEATURE_ARGS=()
    ;;
  binary|doc|net|data)
    CARGO_FEATURE_ARGS=(--no-default-features --features "$MODE")
    ;;
  *)
    echo "Usage: $0 [all|binary|doc|net|data]" >&2
    exit 1
    ;;
esac

if ! command -v wasm-bindgen >/dev/null 2>&1; then
  echo "error: wasm-bindgen CLI not found. Install with:" >&2
  echo "  cargo install wasm-bindgen-cli --version 0.2.130 --locked" >&2
  exit 1
fi

echo "Building binray-wasm ($MODE) for wasm32-unknown-unknown..."
cargo build --target wasm32-unknown-unknown --release -p binray-wasm "${CARGO_FEATURE_ARGS[@]}"

OUT_DIR="pkg/${MODE}"
mkdir -p "$OUT_DIR"

wasm-bindgen \
  --target web \
  --out-dir "$OUT_DIR" \
  --out-name binray_wasm \
  "target/wasm32-unknown-unknown/release/binray_wasm.wasm"

if command -v wasm-opt >/dev/null 2>&1; then
  echo "Optimizing ${OUT_DIR}/binray_wasm_bg.wasm with wasm-opt -Oz..."
  wasm-opt -Oz -o "${OUT_DIR}/binray_wasm_bg.wasm" "${OUT_DIR}/binray_wasm_bg.wasm"
fi

echo "Generated WASM package in ${OUT_DIR}:"
ls -lh "$OUT_DIR"
