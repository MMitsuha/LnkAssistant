#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
APPEX_NAME="LnkQuickLookPreview.appex"
BUNDLE_ID="io.github.MMitsuha.LnkAssistant.QuickLookPreview"
MIN_MACOS="13.0"

resolve_sdk() {
    if [[ -n "${SDKROOT:-}" && -d "${SDKROOT}" ]]; then
        printf '%s\n' "${SDKROOT}"
        return
    fi
    local sdk=""
    if sdk="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null)" && [[ -d "${sdk}" ]]; then
        printf '%s\n' "${sdk}"
        return
    fi
    for candidate in \
        "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk" \
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"; do
        if [[ -d "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return
        fi
    done
    echo "Error: Could not locate macOS SDK." >&2
    exit 1
}

cmd_test() {
    local sdk
    sdk="$(resolve_sdk)"
    local modcache="${BUILD_DIR}/ModuleCache"
    mkdir -p "${BUILD_DIR}" "${modcache}"

    echo "==> Validating Info.plist and entitlements..."
    plutil -lint "${SCRIPT_DIR}/Info.plist"
    plutil -lint "${SCRIPT_DIR}/QuickLookExtension.entitlements"

    echo "==> Compiling and running Swift unit tests..."
    swiftc \
        -sdk "${sdk}" \
        -module-cache-path "${modcache}" \
        -O \
        "${SCRIPT_DIR}/LnkMiniParser.swift" \
        "${SCRIPT_DIR}/PreviewRenderer.swift" \
        "${SCRIPT_DIR}/Tests.swift" \
        -o "${BUILD_DIR}/LnkQuickLookTests"
    "${BUILD_DIR}/LnkQuickLookTests"

    echo "==> Typechecking Quick Look Preview Extension against macOS SDK..."
    swiftc \
        -typecheck \
        -sdk "${sdk}" \
        -module-cache-path "${modcache}" \
        -framework QuickLookUI \
        -framework UniformTypeIdentifiers \
        -framework Cocoa \
        "${SCRIPT_DIR}/LnkMiniParser.swift" \
        "${SCRIPT_DIR}/PreviewRenderer.swift" \
        "${SCRIPT_DIR}/PreviewViewController.swift"

    echo "==> All checks and tests passed!"
}

cmd_appex() {
    local sdk
    sdk="$(resolve_sdk)"
    mkdir -p "${BUILD_DIR}"

    if command -v xcodegen >/dev/null 2>&1 && command -v xcodebuild >/dev/null 2>&1; then
        echo "==> Building ${APPEX_NAME} via XcodeGen + xcodebuild..."
        (
            cd "${SCRIPT_DIR}"
            xcodegen generate --spec project.yml
            xcodebuild \
                -project LnkQuickLookExtension.xcodeproj \
                -scheme LnkQuickLookPreview \
                -configuration Release \
                -derivedDataPath "${BUILD_DIR}/DerivedData" \
                CODE_SIGN_IDENTITY="-" \
                CODE_SIGNING_REQUIRED=NO \
                build
        )
        local built="${BUILD_DIR}/DerivedData/Build/Products/Release/${APPEX_NAME}"
        rm -rf "${BUILD_DIR}/${APPEX_NAME}"
        ditto "${built}" "${BUILD_DIR}/${APPEX_NAME}"
    else
        echo "==> XcodeGen/xcodebuild not found; building ${APPEX_NAME} directly with swiftc..."
        local appex="${BUILD_DIR}/${APPEX_NAME}"
        local arch
        arch="$(uname -m)"
        rm -rf "${appex}"
        mkdir -p "${appex}/Contents/MacOS"

        swiftc \
            -sdk "${sdk}" \
            -module-cache-path "${BUILD_DIR}/ModuleCache" \
            -target "${arch}-apple-macos${MIN_MACOS}" \
            -O \
            -module-name LnkQuickLookPreview \
            -parse-as-library \
            -application-extension \
            -Xlinker -e -Xlinker _NSExtensionMain \
            -framework Cocoa \
            -framework QuickLookUI \
            -framework UniformTypeIdentifiers \
            -framework CryptoKit \
            "${SCRIPT_DIR}/LnkMiniParser.swift" \
            "${SCRIPT_DIR}/PreviewRenderer.swift" \
            "${SCRIPT_DIR}/PreviewViewController.swift" \
            -o "${appex}/Contents/MacOS/LnkQuickLookPreview"

        cp "${SCRIPT_DIR}/Info.plist" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleDevelopmentRegion -string "en" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleExecutable -string "LnkQuickLookPreview" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleIdentifier -string "${BUNDLE_ID}" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleName -string "LnkQuickLookPreview" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleShortVersionString -string "1.0.0" "${appex}/Contents/Info.plist"
        plutil -replace CFBundleVersion -string "1" "${appex}/Contents/Info.plist"
        plutil -replace LSMinimumSystemVersion -string "${MIN_MACOS}" "${appex}/Contents/Info.plist"
        plutil -replace NSExtension.NSExtensionPrincipalClass -string "LnkQuickLookPreview.PreviewViewController" "${appex}/Contents/Info.plist"
        plutil -lint "${appex}/Contents/Info.plist"
    fi

    echo "==> Ad-hoc signing ${APPEX_NAME} with sandbox entitlements..."
    codesign --force --sign "${CODESIGN_IDENTITY:--}" \
        --entitlements "${SCRIPT_DIR}/QuickLookExtension.entitlements" \
        --options runtime \
        "${BUILD_DIR}/${APPEX_NAME}"
    codesign --verify --strict "${BUILD_DIR}/${APPEX_NAME}"

    echo "==> Built: ${BUILD_DIR}/${APPEX_NAME}"
}

cmd_embed() {
    local app_path="${1:-}"
    if [[ -z "${app_path}" || ! -d "${app_path}/Contents" ]]; then
        echo "Usage: $0 embed /path/to/LnkAssistant.app" >&2
        exit 1
    fi
    if [[ ! -d "${BUILD_DIR}/${APPEX_NAME}" ]]; then
        cmd_appex
    fi

    local plugins_dir="${app_path}/Contents/PlugIns"
    mkdir -p "${plugins_dir}"
    rm -rf "${plugins_dir}/${APPEX_NAME}"
    ditto "${BUILD_DIR}/${APPEX_NAME}" "${plugins_dir}/${APPEX_NAME}"

    local sign_id="${CODESIGN_IDENTITY:--}"
    echo "==> Signing embedded extension and host app inside-out..."
    codesign --force --sign "${sign_id}" \
        --entitlements "${SCRIPT_DIR}/QuickLookExtension.entitlements" \
        --options runtime \
        "${plugins_dir}/${APPEX_NAME}"
    codesign --force --sign "${sign_id}" "${app_path}"
    codesign --verify --deep --strict "${app_path}"

    cat <<EOF

==> Embedded ${APPEX_NAME} into ${plugins_dir}

Next steps to register and test in Finder Quick Look:
  1. Launch ${app_path} once (or register with PlugInKit):
       pluginkit -a "${plugins_dir}/${APPEX_NAME}"
       pluginkit -e use -i "${BUNDLE_ID}"
  2. Reset Quick Look generator cache:
       qlmanage -r && qlmanage -r cache
  3. Test with any .lnk or .url file:
       qlmanage -p /path/to/sample.lnk
EOF
}

case "${1:-test}" in
    test)
        cmd_test
        ;;
    appex)
        cmd_appex
        ;;
    embed)
        cmd_embed "${2:-}"
        ;;
    *)
        echo "Usage: $0 {test|appex|embed /path/to/LnkAssistant.app}" >&2
        exit 1
        ;;
esac
