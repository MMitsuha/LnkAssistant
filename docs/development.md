# Build, test and publish

[Home](../README.md) · [简体中文](../README.zh-CN.md) · [Rewrite notes](rewrite.md)

## Build locally

Use a C++20 compiler, [Xmake](https://xmake.io/) and a Qt 6.8 desktop kit with Widgets and the ICO image plugin. CI uses Qt 6.8.3. Match the Qt kit to your compiler and architecture.

Run the commands from the repository root. Replace the example path with the kit directory containing `bin/qmake` or `bin/qmake.exe`.

| Host | Example kit |
| --- | --- |
| Windows with MSVC 2022 | `C:/Qt/6.8.3/msvc2022_64` |
| macOS | `$HOME/Qt/6.8.3/macos` |
| Linux | `$HOME/Qt/6.8.3/gcc_64` |

```sh
xmake f -m release --qt="$HOME/Qt/6.8.3/macos"
xmake build LnkAssistant
xmake build lnk-cli
xmake run LnkAssistant
```

To open a specific shortcut at startup, use `xmake run LnkAssistant "Weekly notes.lnk"`, or pass a folder to open Batch mode. For headless scripting and automation, run `xmake run lnk-cli --help`. For the macOS deployment target used by CI, add `--target_minver=13.0` to the configuration command.

## Run tests

```sh
xmake build LnkTests
xmake run LnkTests
xmake build FeatureTests
xmake run FeatureTests
xmake build WindowTests
QT_QPA_PLATFORM=offscreen xmake run WindowTests
```

Additional companion suites:

```sh
# Standalone zero-Qt C++20 core & Web JS engine
clang++ -std=c++20 -O2 -DLNK_CORE_SELF_TEST -Icore web/wasm_bridge.cpp -o /tmp/lnk_core_test && /tmp/lnk_core_test
node web/test_web.mjs

# macOS Quick Look Preview Extension (macOS 13+)
./macos/QuickLookExtension/build.sh test
```

In PowerShell, replace the last line with the following commands.

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
xmake run WindowTests
```

The window test uses a temporary directory. Optionally pass a local EXE or DLL containing icons as an argument to `WindowTests` to exercise PE resource extraction.

## Verify a package

Download the archives and the matching `SHA256SUMS` from the same build. For Actions previews, extract each outer artifact ZIP into one directory, keeping the inner platform archives intact. Run the checks in that directory.

| Platform | Command |
| --- | --- |
| Linux | `sha256sum -c SHA256SUMS` |
| macOS | `shasum -a 256 -c SHA256SUMS` |
| Windows PowerShell | `Get-FileHash .\LnkAssistant-*.zip -Algorithm SHA256` |

The first two commands check all three archives. For a single download, run `sha256sum <filename>` or `shasum -a 256 <filename>` and compare the result with that filename's entry. In PowerShell, compare the displayed hash with the same entry, ignoring letter case.

## CI and releases

The [workflow](../.github/workflows/xmake.yml) builds all three platforms and runs the tests. The [packaging script](../.github/scripts/package.py) stages the tested application with Qt libraries and plugins, checks that it stays running offscreen for three seconds and compresses it. The verification job checks archive integrity and generates SHA-256 checksums.

| Event | Output |
| --- | --- |
| Pull request into `main` | Build and test results |
| Push to `main` or manual run on a branch | Three preview packages and checksums retained for 14 days |
| Push a tag such as `v1.2.3-rc.1` | GitHub prerelease with generated notes, packages and checksums |
| Push a tag such as `v1.2.3` | GitHub Release with generated notes, packages and checksums |

To publish from a tested commit, choose an unused version, check out the intended commit and push the corresponding annotated tag. Replace the example version in both commands.

```sh
git tag -a v1.2.3 -m "Lnk Assistant 1.2.3"
git push origin v1.2.3
```

Only a tag push starts publication. The release job runs after archive verification, checks the hashes again and uses the built-in GitHub token with `contents: write`. A manual workflow run builds artifacts without publishing.
