# Lnk Assistant

[![Xmake](https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml/badge.svg)](https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml)

Inspect and create Windows shortcuts on a desktop with Qt 6. The application
reads and writes [MS-SHLLINK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943)
data locally. It never launches the target.

## Inspect

Drop a shortcut on the window, use **Open**, or enter the file path and press
Return. The executable also accepts a shortcut path as its first argument.
Select a field and use **Copy value** or the standard copy shortcut.

The report includes the header, UTC timestamps, flags, target ID list, local
volume or network share, strings, and common extra blocks. The target is
reconstructed from stored metadata. It may differ from the path Windows
resolves after a file moves.

## Generate

Enter a Windows target, optionally mark it as a folder, and choose
**Save shortcut**. Use an unquoted path and put command-line arguments in
their own field. Examples include `C:\Docs\Report.pdf`, `..\Report.pdf` and
`\\server\share\Report.pdf`. Relative paths start from the shortcut's
directory. Optional fields include a description, working directory, icon
location and index, window mode, and hotkey. After saving, the app opens
the new file in **Inspect** for review.

Generation writes Unicode strings and local or network LinkInfo for absolute
paths. It does not query the target, so timestamps, size, and volume identity
are left unspecified. It creates a new shortcut without copying tracking
data, shell namespace items, or property stores from another file.

## Encodings, properties and icons

Use **Legacy encoding** to re-read older shortcuts. Windows-1252 is the
default. Other choices include GBK, Big5, Japanese CP932, Korean CP949,
Windows-1251, UTF-8 and Latin-1. Unicode fields are read independently.
The original Windows code page is not reliably recorded in shortcuts.

The extra data section shows property format IDs, property names or numeric
IDs, and decoded values for common strings, string vectors, integers,
booleans, timestamps and GUIDs. Other types show their type code, byte
count and up to 32 bytes in hex.

Choose **Preview local icon** and select an ICO file or a Windows EXE or
DLL containing icons. The app reads the resource data without running the
file. It does not automatically follow the icon path stored in a shortcut.
For EXE and DLL resources, use a zero-based group index or a negative resource
ID. **Export PNG** saves the selected frame at its original resolution.

## Format limits

- **Read limit** defaults to 16 MiB and can be raised to 64 or 256 MiB.
  A complete header, bounded sections and a terminal block are required.
  Individual terminated strings and property strings are limited to 1 MiB.
- Unknown extra blocks show their signature and size. Some shell namespace
  items have no displayable file path.
- Icon sources are limited to 256 MiB. Embedded groups can contain up to
  256 frames and 16 MiB of reconstructed ICO data. The first available
  resource language is used.

## Build and run

Install Qt 6.8 with Widgets and the ICO image plugin, Xmake, and a C++20 compiler. Point Xmake at
the Qt kit directory containing `bin/qmake`.

```sh
xmake f --qt=/path/to/Qt/6.8.3/macos
xmake
xmake run LnkAssistant
```

## Tests

```sh
xmake build LnkTests
xmake run LnkTests
xmake build WindowTests
QT_QPA_PLATFORM=offscreen xmake run WindowTests
```

The codec tests cover fixed binary samples, Unicode round trips, invalid
offsets, and truncated input. The window test saves a shortcut in a temporary
directory, verifies the displayed target, and checks failed opens.

CI builds on macOS, Ubuntu and Windows. The Windows job also asks Windows
Shell to read a generated file and uses the inspector to read a shortcut
created by Windows. Neither test launches the shortcut.

## Packages and releases

Download published builds from [GitHub Releases](https://github.com/MMitsuha/LnkAssistant/releases).
Each release includes three archives and a `SHA256SUMS` file.

| Platform | Package | How to run |
| --- | --- | --- |
| Windows x86-64 | ZIP with Qt DLLs | Extract the whole folder and open `LnkAssistant.exe`. |
| macOS Apple silicon | ZIP with the app bundle | Extract the app and move it to Applications. The build is ad-hoc signed and is not notarized. |
| Linux x86-64 | tar.gz with Qt libraries | Extract and run `./LnkAssistant/LnkAssistant`. Use a recent Ubuntu-compatible system with X11 or XWayland and XCB dependencies. |

Pushes to `main` and manual [Xmake workflow runs](https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml)
produce downloadable artifacts for 14 days. Pull requests run the build and tests only.

To publish, push a new version tag pointing at the tested commit. For example,
after choosing the version and checking out the desired commit, run

```sh
git tag -a v1.2.3 -m "Lnk Assistant 1.2.3"
git push origin v1.2.3
```

A suffix such as `v1.2.3-rc.1` marks the release as a prerelease.
Only a tag push publishes. All platforms must pass tests, packaged startup
checks and archive verification first. The release job uses the built-in
GitHub token and generates release notes automatically. To check downloaded
archives, place them next to `SHA256SUMS` and run `sha256sum -c SHA256SUMS`
or `shasum -a 256 -c SHA256SUMS` on macOS.
