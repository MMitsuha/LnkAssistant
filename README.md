![Lnk Assistant — Windows Shell Links](imgs/banner.svg)

<p align="center">
  <a href="https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml"><img alt="Build, test and package" src="https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml/badge.svg?branch=main"></a>
  <img alt="C++20" src="https://img.shields.io/badge/C%2B%2B-20-21567b">
  <img alt="Qt 6.8" src="https://img.shields.io/badge/Qt-6.8-14796e">
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="#download">Download</a> · <a href="docs/rewrite.md">What changed</a> · <a href="docs/development.md">Build &amp; test</a>
</p>

**Lnk Assistant** reads, audits, compares, migrates, and creates Windows shortcuts (`.lnk`), Internet shortcuts (`.url`), and Windows Jump Lists (`.automaticDestinations-ms` / `.customDestinations-ms`) on Windows, macOS and Linux. Inspecting a shortcut never launches its target.

| Inspect a shortcut | Create a shortcut |
| :---: | :---: |
| [![The target ID list and strings saved in Weekly notes.lnk](imgs/inspect.png)](imgs/inspect.png) | [![Generate form with a Notepad target, document argument and hotkey](imgs/generate.png)](imgs/generate.png) |

## Highlights

- **Security & DFIR Triage**: Static risk scoring & warnings for CVE-2025-9491 argument padding, LOLBins & PowerShell obfuscation, UNC/WebDAV NTLM icon leaks, icon/double-extension masquerading, target-source mismatches, and trailing overlay payloads (with magic sniffing, SHA-256, and safe overlay extraction).
- **Deep Forensics Decoding**: Decodes `TrackerDataBlock` RFC 4122 UUIDv1 into creator MAC address, exact UTC timestamp and clock sequence; decodes `0xbeef0004` MFT File Reference Numbers and DOS timestamps; resolves `CSIDL_*` special folders, `WNNC_NET_*` network providers, full `ConsoleDataBlock` settings, and common Windows Shell Property Keys.
- **Structure ↔ Hex Byte-Map**: Collapsible side-by-side hex viewer with color-coded structural regions and bidirectional selection sync between parsed tree fields and raw file bytes.
- **Jump Lists & `.url` Support**: Parse `.automaticDestinations-ms` (OLE CFB v3/v4 + `DestList` metadata) and `.customDestinations-ms` Jump Lists as well as `.url` Internet shortcuts.
- **Inspect ↔ Generate Workflow**: One-click **Edit in Generate**, **Save sanitized copy** (strips `TrackerDataBlock`, Machine ID, volume serial, timestamps & overlay), **Run as administrator (`RunAsUser`)**, `%ENV%` targets/icons (`EnvironmentVariableDataBlock` / `IconEnvironmentDataBlock`), preset templates, and live effective command preview.
- **Visual Icon Browser**: Browse all `RT_GROUP_ICON` groups in `.exe`/`.dll` files as a thumbnail grid, inspect every resolution frame inside an `.ico`, export any frame to PNG, or send directly into Generate.
- **Batch Scan, Migration & Diff**: Drop folders to scan recursively, export JSON / CSV / Markdown reports, bulk find-and-replace shortcut paths (`D:\Tools` → `E:\Tools`), or compare two shortcuts side-by-side.
- **Cross-Platform Extras**: Configurable Windows-to-local path mappings (SMB / Wine / external drives with safe Reveal in Finder/File Manager), legacy encoding auto-candidate banner, multi-tab inspection, Recent Files, live English / 简体中文 UI switching, headless **`lnk-cli`** binary, zero-upload **`web/`** WebAssembly/JS edition, and **`macos/QuickLookExtension/`** Finder Spacebar preview extension.

## Download

**[Get a preview build](https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml?query=branch%3Amain+is%3Asuccess)** · [Published releases](https://github.com/MMitsuha/LnkAssistant/releases)

For a preview, sign in to GitHub, open a successful `main` run, and scroll to **Artifacts**. Download the package for your platform and unpack the outer ZIP first. Preview artifacts expire after 14 days. Tagged releases provide the archives directly.

| Package | Getting started |
| --- | --- |
| **Windows** · x86-64 | Extract the whole ZIP and run `LnkAssistant.exe` alongside its DLLs. If a runtime DLL is missing, install the [Microsoft Visual C++ x64 runtime](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist). |
| **macOS** · Apple silicon | Unzip the app and move it to Applications. The build targets macOS 13 or later. It is ad-hoc signed and has no Apple notarization. |
| **Linux** · x86-64 | Extract the `.tar.gz` and run `./LnkAssistant/LnkAssistant`. Use a recent Ubuntu-compatible desktop with X11 or XWayland and the XCB libraries. |

[Verify the download with SHA-256](docs/development.md#verify-a-package)

## Try it

### Inspect a file

Drop a `.lnk` onto **Inspect**, choose **Open…**, or pass the file path as the first argument to the application. Select a row and use **Copy value** or the standard copy shortcut.

- **Target** shows the path reconstructed from stored metadata. Windows may resolve a moved file differently.
- **Header** shows flags, file attributes, UTC timestamps, hotkey, window mode and icon index.
- **Target ID list** and **Link information** show path components, volume details and network shares. **Strings** keeps arguments separate from the target.
- **Extra data** includes environment paths, known folders, tracking information and supported property values. [See the format coverage and limits](docs/rewrite.md#format-coverage).

If old filenames look wrong, change **Legacy encoding**. Try GBK for Simplified Chinese or Big5 for Traditional Chinese. The setting only affects non-Unicode fields.

### Create the example above

In **Generate**, enter the following fields and choose **Save shortcut…**. Only the target is required. The saved file opens in **Inspect** so you can check the result.

| Field | Example |
| --- | --- |
| Target | `C:\Windows\System32\notepad.exe` |
| Working directory | `C:\Notes` |
| Arguments | `"Weekly notes.txt"` |
| Description | `Weekly notes` |
| Icon location | `C:\Windows\System32\notepad.exe` |
| Hotkey | <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>N</kbd> |

Leave the target unquoted. Relative paths such as `..\Report.pdf` start at the shortcut's directory. UNC paths such as `\\server\share\Report.pdf` work too. For a directory, select **Target is a folder**.

### Export an icon

Choose **Preview local icon…** and select an ICO, EXE or DLL. For executable resources, `0` selects the first icon group and `-101` requests resource ID 101. **Export PNG…** saves the selected frame at its original resolution. The app reads the selected file locally and never follows the shortcut's icon path automatically.

## Development

The rewrite separates the Qt Widgets interface from the [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943) reader and writer. The [rewrite notes](docs/rewrite.md) explain how paths are stored, what gets decoded and how Windows compatibility is tested.

With a C++20 compiler, Qt 6.8 and Xmake installed, point Xmake at your Qt kit.

```sh
xmake f -m release --qt=/path/to/Qt/6.8.3/macos
xmake build LnkAssistant
xmake run LnkAssistant
```

[Build, test and publish](docs/development.md) · [Report an issue](https://github.com/MMitsuha/LnkAssistant/issues)
