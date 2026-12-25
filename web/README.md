# LnkAssistant Web

A zero-dependency, 100% client-side web interface for inspecting, auditing, diffing, sanitizing, and generating Windows Shell Link (`.lnk`) and Internet Shortcut (`.url`) files directly in your browser.

- **Zero uploads, zero external requests**: All parsing, forensic decoding, SHA-256 hashing, and shortcut generation run locally in the browser. Inspecting a shortcut never executes its target.
- **Static hosting ready**: Works from any static HTTP server (GitHub Pages, Cloudflare Pages, Nginx, or `python3 -m http.server`).
- **Bilingual & Theme-aware**: Built-in English / 简体中文 toggle and automatic Light/Dark mode with manual override.

## Features

- **Inspect**:
  - Drag-and-drop or open `.lnk` and `.url` files (or load built-in demo samples).
  - Top summary card with SHA-256, effective command preview (with hidden-whitespace visualizer for CVE-2025-9491 padding), timestamps, and forensic highlights.
  - Static Risk Audit banner (`Clean` / `Low` / `Medium` / `High` / `Critical`) checking CVE-2025-9491 padding, LOLBins, Base64/shell obfuscation, NTLM icon leaks, icon/double-extension masquerading, target path mismatches, and trailing overlay payloads.
  - Deep forensic decoding for `TrackerDataBlock` (`0xa0000003`) UUIDv1 MAC addresses / UTC timestamps / clock sequences and Shell Item `0xbeef0004` MFT references & DOS timestamps.
  - Legacy ANSI encoding selector (`windows-1252`, `gbk`, `big5`, `shift-jis`, `euc-kr`, `windows-1251`, `utf-8`, `iso-8859-1`) with automatic candidate suggestions for non-ASCII legacy fields.
  - Collapsible parsed structure tree synchronized two-way with an interactive color-coded **Hex Byte-Map** (click any field to highlight and scroll its bytes; click any byte to select its owning field).
  - One-click **Edit in Generate**, **Save Sanitized `.lnk`**, **Export JSON**, **Export Markdown**, and **Extract Trailing Overlay**.
- **Generate**:
  - Create clean Unicode `.lnk` or `.url` files offline with 5 built-in presets (PowerShell Script Runner, Admin Terminal, Portable Relative App, Network Share Folder, Browser Profile).
  - Supports Drive, Relative, UNC, and `%ENV%` targets and icons, Folder flag, Run as Administrator (UAC), Window Mode, Hotkey builder, live effective command preview, and instant download or in-app inspection.
- **Diff**:
  - Drop or select two `.lnk`/`.url` files (or compare a file against its sanitized version) for field-by-field comparison with a **Differences only** filter and summary stats.

## Local Preview

Because the web app loads ES modules (`<script type="module">`), serve the `web/` directory over local HTTP:

```sh
cd web
python3 -m http.server 8080
```

Then open [http://localhost:8080](http://localhost:8080) in your browser.

## Running Tests

Verify the parser, generator, forensic decoders, security audit engine, sanitizer, diff engine, export helpers, and byte-span invariants with Node.js (v18+):

```sh
node web/test_web.mjs
```

## Optional WebAssembly Build

The app works out of the box using the pure-JavaScript implementation in `web/lnk_parser.js`. To optionally compile the C++20 core to WebAssembly via Emscripten (`emcc`):

```sh
source /path/to/emsdk/emsdk_env.sh
./web/build_wasm.sh
```

This generates `web/lnk_wasm.js` and `web/lnk_wasm.wasm`, which `lnk_parser.js` detects and loads automatically on startup.
