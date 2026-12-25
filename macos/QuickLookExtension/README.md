# LnkAssistant macOS Quick Look Preview Extension

A sandboxed, zero-dependency macOS 13+ Quick Look Preview Extension (`QLPreviewProvider` / `QLPreviewingController`) that lets Finder users press **Spacebar** on any Windows `.lnk` (MS-SHLLINK) or `.url` (Internet Shortcut) file to inspect its full target, command line, forensics, and security warnings — **without ever executing or dereferencing the shortcut target**.

## What It Shows in Quick Look

- **Risk Badge & Static Security Warnings**:
  - **CVE-2025-9491** argument whitespace / control-character padding detection (with revealed payload)
  - **LOLBins** & script interpreters (`powershell.exe`, `cmd.exe`, `mshta.exe`, `rundll32.exe`, `certutil.exe`, etc.)
  - **Obfuscated / hidden PowerShell** (`-enc`, `-w hidden`, `-ep bypass`, download cradles, caret/backtick obfuscation)
  - **NTLM / SMB remote icon leak** (`\\server\share\icon.ico` in `.lnk` or `.url`) and remote UNC targets
  - **Icon & double-extension masquerading** (e.g., `Invoice.pdf.lnk` pointing to a script or executable)
  - **Trailing overlay / appended payload detection** (PE/MZ, ZIP, RAR, 7z, PDF, CAB, embedded scripts after the MS-SHLLINK terminal block)
  - Minimized/hidden launch window (`SW_SHOWMINNOACTIVE`, `SW_HIDE`) & UAC elevation (`RunAsUser`)
- **Effective Command & Metadata**: Target, arguments, working directory, description, relative path, icon location & index, window mode, hotkey, file attributes, target size, and UTC Created/Modified/Accessed timestamps.
- **Target Resolution Sources**: `LinkInfo` (local base path, volume serial/label, UNC network share), `Target IDList` (root folder + `0xBEEF0004` Unicode long names), `EnvironmentVariableDataBlock` (`0xA0000001`), `IconEnvironmentDataBlock` (`0xA0000007`), `KnownFolderDataBlock`, and `ShimDataBlock`.
- **Forensics & Attribution**: File SHA-256, `TrackerDataBlock` (`0xA0000003`) Machine ID + UUIDv1 MAC address, UTC creation timestamp, and clock sequence, plus trailing overlay offset/magic/SHA-256.
- **Native Light & Dark Mode**: Rendered as self-contained HTML5 with `@media (prefers-color-scheme: dark)`, strict HTML escaping, and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';`.

## Files

| File | Purpose |
| --- | --- |
| `LnkMiniParser.swift` | Bounds-checked pure-Swift `.lnk` & `.url` parser, UUIDv1 forensic decoder, and static risk scanner |
| `PreviewRenderer.swift` | Self-contained, XSS-safe light/dark HTML5 preview card renderer |
| `PreviewViewController.swift` | `QLPreviewProvider` / `QLPreviewingController` data-based preview extension entry point |
| `Info.plist` | Extension point (`com.apple.quicklook.preview`), `QLIsDataBasedPreview = true`, and `.lnk`/`.url` UTI declarations |
| `QuickLookExtension.entitlements` | Strict App Sandbox read-only entitlements (no network, no write) |
| `project.yml` | XcodeGen specification to generate `LnkQuickLookExtension.xcodeproj` |
| `build.sh` | Compile/test, `.appex` build, and `LnkAssistant.app` embedding script |
| `Tests.swift` | Standalone unit tests for parsing, forensics, risk scanning, XSS escaping, and fuzz/truncation safety |

## Quick Verification & Unit Tests

Run all unit tests, plist lint checks, and Quick Look SDK typechecking directly from this directory:

```bash
cd macos/QuickLookExtension
chmod +x build.sh
./build.sh test
```

## Building `LnkQuickLookPreview.appex`

### Option A: Using `build.sh` (XcodeGen + `xcodebuild`, with `swiftc` fallback)

```bash
./build.sh appex
# Output: macos/QuickLookExtension/build/LnkQuickLookPreview.appex
```

### Option B: Generating an Xcode project with XcodeGen

```bash
brew install xcodegen
xcodegen generate --spec project.yml
open LnkQuickLookExtension.xcodeproj
```

## Embedding into `LnkAssistant.app`

macOS discovers Quick Look Preview Extensions inside a host application's `Contents/PlugIns/` directory. The extension's bundle identifier (`io.github.MMitsuha.LnkAssistant.QuickLookPreview`) matches the host app's `io.github.MMitsuha.LnkAssistant` prefix.

```bash
./build.sh embed /path/to/LnkAssistant.app
```

> **Note for host app `Info.plist`**: For system-wide `.lnk` UTI recognition in Finder before the extension runs, ensure `LnkAssistant.app/Contents/Info.plist` also declares `UTExportedTypeDeclarations` for `io.github.mmitsuha.windows-shortcut` (matching `Info.plist` in this directory).

## Registering & Testing with `qlmanage`

After embedding and signing `LnkAssistant.app`, register the extension and test it on any `.lnk` or `.url` file:

```bash
# 1. Register the embedded extension with PlugInKit (or launch LnkAssistant.app once)
pluginkit -a /path/to/LnkAssistant.app/Contents/PlugIns/LnkQuickLookPreview.appex
pluginkit -e use -i io.github.MMitsuha.LnkAssistant.QuickLookPreview

# 2. Verify registration
pluginkit -m -v -i io.github.MMitsuha.LnkAssistant.QuickLookPreview

# 3. Refresh Quick Look daemon and cache
qlmanage -r && qlmanage -r cache

# 4. Preview a .lnk or .url file from Terminal
qlmanage -p /path/to/sample.lnk
qlmanage -p /path/to/sample.url
```

Once registered, selecting any `.lnk` or `.url` file in Finder and pressing **Spacebar** immediately opens the LnkAssistant static security preview card.
