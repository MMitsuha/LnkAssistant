#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(cd "${SCRIPT_DIR}/../core" && pwd)"

if ! command -v emcc >/dev/null 2>&1; then
  echo "Error: Emscripten (emcc) not found in PATH." >&2
  echo "Install Emscripten SDK (https://emscripten.org/docs/getting_started/downloads.html)" >&2
  echo "and run 'source emsdk_env.sh', then re-run this script." >&2
  echo "" >&2
  echo "Note: The Web Inspector works immediately without WASM using web/lnk_parser.js." >&2
  exit 1
fi

echo "Building LnkAssistant WebAssembly module..."
emcc \
  -std=c++20 \
  -O3 \
  -I"${CORE_DIR}" \
  "${SCRIPT_DIR}/wasm_bridge.cpp" \
  --bind \
  -sMODULARIZE=1 \
  -sEXPORT_ES6=1 \
  -sEXPORT_NAME="createLnkWasm" \
  -sALLOW_MEMORY_GROWTH=1 \
  -sENVIRONMENT="web,worker,node" \
  -sEXPORTED_FUNCTIONS="['_lnk_parse_json','_lnk_generate_bytes','_lnk_free']" \
  -sFILESYSTEM=0 \
  -o "${SCRIPT_DIR}/lnk_wasm.js"

echo "Done! Generated:"
echo "  ${SCRIPT_DIR}/lnk_wasm.js"
echo "  ${SCRIPT_DIR}/lnk_wasm.wasm"
