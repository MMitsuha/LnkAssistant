# The Lnk Assistant rewrite

[Home](../README.md) · [简体中文](../README.zh-CN.md) · [Development](development.md)

The original app displayed fields from a shortcut in a fixed form. The rewrite adds a writer, a grouped inspector and an icon viewer. The reader and writer can be tested without opening a window.

## What changed

| Change | What it means in the app | Implementation |
| --- | --- | --- |
| Separate parsing from presentation | A failed open clears the previous result. Load a second file without carrying over old fields. | [Window](../src/mainwindow.cpp) · [Report and shortcut types](../src/lnk.h) |
| Read bounded sections | The reader checks the Shell Link header and class ID, reads little-endian values, and checks each slice against its containing block. | [Block reader](../src/block.h) · [Parser](../src/lnk.cpp) |
| Write shortcuts | Generate a fresh link, save it through Qt's save-file API, then inspect the bytes on disk. | [Writer](../src/writer.cpp) |
| Decode older metadata | Switch the assumed code page and read the original file again. | [Encoding](../src/encoding.cpp) |
| Inspect properties | See names such as `AppUserModel.ID`, their values and the format GUID. | [Properties](../src/properties.cpp) · [Known folders](../src/guid.cpp) |
| Read icon resources | Choose a local file and extract the largest available icon frame as PNG. | [ICO and PE resources](../src/icons.cpp) |

## How the target is stored

| Input | Structures written | Example |
| --- | --- | --- |
| Drive path | Local `LinkInfo` and, when representable, a filesystem `LinkTargetIDList` rooted at This PC | `C:\Notes\Weekly notes.txt` |
| Relative path | Unicode `RelativePath` in `StringData` | `..\Notes\Weekly notes.txt` |
| UNC path | Network `LinkInfo` with a server, share and common suffix | `\\files\team\Notes\Weekly notes.txt` |

The filesystem ID list lets Windows Shell retrieve a local target before resolving `LinkInfo`. It is omitted if the list would exceed its 16-bit length or contains a `.` or `..` component. The writer retains the full local path in `LinkInfo` in those cases.

When reading, the inspector first uses a path from `LinkInfo`, then falls back to the ID list or relative path. An environment target takes precedence if the shortcut requests it or the other fields have no target. The inspector displays stored environment strings without expanding them. Virtual shell objects may have no filesystem path.

**Generate creates a new file.** It does not fetch the target's size, timestamps or volume identity. Saving a new link over an existing shortcut can discard tracking data, custom properties and shell-specific metadata. Save to a different filename if you need to keep the original.

## Format coverage

The file format follows Microsoft's [MS-SHLLINK specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943). The inspector reports common structures and selected fields within them.

- **Header and strings** include flags, attributes, UTC timestamps, size, window mode, hotkey, icon index, description, relative path, working directory, arguments and icon location.
- **Shell items** cover common root folders, volumes, network locations and file entries, including long and localized names when available.
- **Extra data** includes environment target and icon, console font and code page, tracker IDs, known and special folders, Darwin ID, compatibility layer, property store and Vista ID list. Unknown blocks show their signature and length.
- **Stored properties** include strings, Unicode string vectors, integers, booleans, timestamps, GUIDs, null and empty values. Unsupported types show their type code, byte count and up to 32 bytes in hexadecimal.
- **Legacy encodings** include Windows-1252 (default), GBK, Big5, Japanese CP932, Korean CP949, Windows-1251, UTF-8 and Latin-1. The original system code page may be unknown. The selector leaves UTF-16 fields unchanged.

## Limits and testing

| Area | Limit |
| --- | --- |
| Shortcut input | 16 MiB by default, selectable up to 64 or 256 MiB. A complete header and terminal block are required. |
| Strings | 1 MiB per terminated string or property string. The writer accepts up to 32,767 UTF-16 code units for the target. |
| Icon source | 256 MiB per file. Up to 256 frames per icon group and 16 MiB per reconstructed ICO. The first available resource language is used. |

[Codec tests](../tests/codec.cpp) cover fixed byte samples, Unicode paths, legacy encodings, property data, invalid offsets and truncated files. [Desktop tests](../tests/window.cpp) check icon reading, form submission, the saved bytes, the displayed target and cleanup after a failed open.

On Windows, the [workflow](../.github/workflows/xmake.yml) asks Windows Shell to read a generated Notepad shortcut. It then creates a native shortcut and passes it to the parser. Both directions check target, arguments and description without launching the program. Network shares, virtual folders and every possible property type are outside this native test's scope.
