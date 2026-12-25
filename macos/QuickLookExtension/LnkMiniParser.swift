import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

// MARK: - Public Data Models

public enum ShortcutFileKind: String, Sendable, Equatable {
    case lnk = "Windows Shell Link (.lnk)"
    case url = "Internet Shortcut (.url)"

    public var shortBadge: String {
        switch self {
        case .lnk: return ".LNK"
        case .url: return ".URL"
        }
    }
}

public enum RiskLevel: Int, Comparable, Sendable, Equatable {
    case clean = 0
    case low = 1
    case medium = 2
    case high = 3
    case critical = 4

    public static func < (lhs: RiskLevel, rhs: RiskLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var displayName: String {
        switch self {
        case .clean: return "Clean"
        case .low: return "Low"
        case .medium: return "Medium"
        case .high: return "High"
        case .critical: return "Critical"
        }
    }
}

public struct SecurityFinding: Sendable, Equatable {
    public let severity: RiskLevel
    public let ruleId: String
    public let title: String
    public let detail: String

    public init(severity: RiskLevel, ruleId: String, title: String, detail: String) {
        self.severity = severity
        self.ruleId = ruleId
        self.title = title
        self.detail = detail
    }
}

public struct SecurityAudit: Sendable, Equatable {
    public let level: RiskLevel
    public let score: Int
    public let findings: [SecurityFinding]

    public init(level: RiskLevel = .clean, score: Int = 0, findings: [SecurityFinding] = []) {
        self.level = level
        self.score = score
        self.findings = findings
    }
}

public struct TrackerForensics: Sendable, Equatable {
    public let machineId: String
    public let droidVolume: String
    public let droidObject: String
    public let birthVolume: String
    public let birthObject: String
    public let macAddress: String?
    public let birthMacAddress: String?
    public let macIsMulticastOrLocal: Bool
    public let createdUtc: String?
    public let birthCreatedUtc: String?
    public let clockSequence: Int?

    public init(
        machineId: String,
        droidVolume: String,
        droidObject: String,
        birthVolume: String,
        birthObject: String,
        macAddress: String?,
        birthMacAddress: String?,
        macIsMulticastOrLocal: Bool,
        createdUtc: String?,
        birthCreatedUtc: String?,
        clockSequence: Int?
    ) {
        self.machineId = machineId
        self.droidVolume = droidVolume
        self.droidObject = droidObject
        self.birthVolume = birthVolume
        self.birthObject = birthObject
        self.macAddress = macAddress
        self.birthMacAddress = birthMacAddress
        self.macIsMulticastOrLocal = macIsMulticastOrLocal
        self.createdUtc = createdUtc
        self.birthCreatedUtc = birthCreatedUtc
        self.clockSequence = clockSequence
    }
}

public struct TargetSources: Sendable, Equatable {
    public var linkInfo: String?
    public var idList: String?
    public var relativePath: String?
    public var envTarget: String?
    public var envIcon: String?
    public var rootFolder: String?
    public var driveType: String?
    public var volumeSerial: String?
    public var volumeLabel: String?
    public var networkShare: String?
    public var commonSuffix: String?

    public init() {}
}

public struct OverlayInfo: Sendable, Equatable {
    public let offset: Int
    public let size: Int
    public let magicDescription: String
    public let sha256: String

    public init(offset: Int, size: Int, magicDescription: String, sha256: String) {
        self.offset = offset
        self.size = size
        self.magicDescription = magicDescription
        self.sha256 = sha256
    }
}

public struct KeyValueField: Sendable, Equatable {
    public let key: String
    public let value: String

    public init(key: String, value: String) {
        self.key = key
        self.value = value
    }
}

public struct LnkPreviewModel: Sendable, Equatable {
    public let kind: ShortcutFileKind
    public let fileName: String
    public let fileSize: Int
    public let fileSha256: String

    public let target: String
    public let effectiveCommand: String
    public let arguments: String
    public let workingDir: String
    public let description: String
    public let relativePath: String
    public let iconLocation: String
    public let iconIndex: Int32
    public let windowMode: String
    public let showCommand: UInt32
    public let hotKey: String
    public let hotKeyRaw: UInt16
    public let runAsAdmin: Bool
    public let isDirectory: Bool

    public let flagsRaw: UInt32
    public let flagNames: [String]
    public let attributesRaw: UInt32
    public let attributeNames: [String]
    public let targetSize: UInt32

    public let createdUtc: String?
    public let accessedUtc: String?
    public let modifiedUtc: String?

    public let sources: TargetSources
    public let tracker: TrackerForensics?
    public let overlay: OverlayInfo?
    public let knownFolder: String?
    public let shimLayer: String?
    public let consoleCodePage: UInt32?
    public let extraUrlFields: [KeyValueField]
    public let audit: SecurityAudit
}

public enum LnkParseError: Error, LocalizedError, Equatable, Sendable {
    case fileTooLarge(size: Int, limit: Int)
    case invalidHeader
    case truncatedStructure(String)
    case invalidStructure(String)

    public var errorDescription: String? {
        switch self {
        case let .fileTooLarge(size, limit):
            return "Shortcut file (\(size) bytes) exceeds the \(limit / (1024 * 1024)) MiB preview limit."
        case .invalidHeader:
            return "Invalid shortcut header or unsupported file format."
        case let .truncatedStructure(detail):
            return "Truncated shortcut structure: \(detail)"
        case let .invalidStructure(detail):
            return "Invalid shortcut structure: \(detail)"
        }
    }
}

// MARK: - Parser Implementation

public enum LnkMiniParser {
    public static let defaultMaxBytes = 16 * 1024 * 1024

    // MS-SHLLINK HeaderSize (0x4C) + LinkCLSID {00021401-0000-0000-C000-000000000046}
    private static let lnkSignature: [UInt8] = [
        0x4C, 0x00, 0x00, 0x00,
        0x01, 0x14, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x46,
    ]

    private static let linkFlagLabels: [String] = [
        "IDList", "LinkInfo", "Name", "RelativePath", "WorkingDir", "Arguments",
        "IconLocation", "Unicode", "ForceNoLinkInfo", "ExpString", "SeparateProcess",
        "Reserved", "DarwinID", "RunAsUser", "ExpIcon", "NoPidlAlias", "Reserved",
        "ShimLayer", "ForceNoLinkTrack", "TargetMetadata", "DisableLinkPathTracking",
        "DisableKnownFolderTracking", "DisableKnownFolderAlias", "AllowLinkToLink",
        "UnaliasOnSave", "PreferEnvironmentPath", "KeepLocalIDListForUNC",
    ]

    private static let fileAttributeLabels: [String] = [
        "ReadOnly", "Hidden", "System", "Reserved", "Directory", "Archive",
        "Device", "Normal", "Temporary", "Sparse", "ReparsePoint", "Compressed",
        "Offline", "NotContentIndexed", "Encrypted",
    ]

    private static let driveTypeNames: [String] = [
        "Unknown", "No root directory", "Removable", "Fixed", "Remote", "CD-ROM", "RAM disk",
    ]

    private static let knownFolderNames: [String: String] = [
        "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
        "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
        "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
        "ff393560-c2a7-11cf-bff4-444553540000": "History",
        "208d2c60-3aea-1069-a2d7-08002b30309d": "Network",
        "d20ea4e1-3957-11d2-a40b-0c5020524153": "Administrative Tools",
        "7bd29e00-76c1-11cf-9dd0-00a0c9034933": "Fonts",
        "fd228cb7-ae11-4ae3-864c-16f3910ab8fe": "Libraries",
        "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
        "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network Connections",
        "374de290-123f-4565-9164-39c4925e467b": "Downloads",
        "b7bede81-df94-4682-a7d8-57a52620b86f": "Programs and Features",
        "d34df89c-7d98-4355-9ad1-5eb0927e5c4a": "Public",
        "1f4de370-d627-11d1-ba4f-00a0c91eedba": "Pictures",
        "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents",
        "3d1d4be3-4556-4f02-935a-24a9c1104a48": "Music",
        "7d1d3a04-debb-4115-95cf-2f29da2920da": "Videos",
        "0762d272-c50a-4bb0-a382-697dcd729b80": "Control Panel",
        "724ef170-a42d-4fef-9f26-b60e846fba4f": "Start Menu",
        "4c5c32ff-bfc0-4b15-8523-4a64f5a117f8": "Quick Access",
        "b97d20bb-f46a-4c97-ba10-5e3608430854": "Device Manager",
        "8e74d236-7f35-4720-b138-1fed0b85ea75": "Sync Center",
        "0ac0837c-bbf8-452a-850d-79d08e667ca7": "This PC",
        "31c0dd25-9439-4f12-bf41-7ff4eda38722": "Recent Items",
        "5fa96407-7e77-483c-ac93-691d05850de8": "Bluetooth Devices",
        "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
        "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users",
        "93412589-74d4-4e4e-ad0e-e0cb621440fd": "OneDrive",
        "98ec0e18-2098-4d44-8644-66979315a281": "Saved Pictures",
        "b7534046-3ec3-4d57-a5df-3bd9c70b8c09": "Applications",
        "1cf1260c-4dd0-4ebb-811f-33c57269944c": "Music",
        "ae50c081-ebd2-438a-8655-8a092e34987a": "Videos",
        "f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a": "Public Videos",
        "6d809377-6af0-444b-8957-a3773f02200e": "Program Files",
        "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "Windows",
        "8983036c-27c0-404b-8f08-102d10dcfd74": "Roaming",
        "4badfc52-5034-46e4-a2ba-21cc987be871": "Startup",
        "df7266ac-9274-4867-8d55-3bd661de872d": "Games",
        "de61d971-5ebc-4f02-a3a9-6c82895e5c04": "Storage Devices",
        "1777f761-68ad-4d8a-87bd-30b759fa33dd": "Favorites",
        "bfb9d5e0-c6a9-404c-b2b2-ae6db6af4968": "Programs",
        "dfdf76a2-c82a-4d63-906a-5644ac457385": "Public Documents",
        "de92c1c7-837f-4f69-a3bb-86e631204a23": "Recorded TV",
        "18989b1d-99b5-455b-841c-ab7c74e4ddfc": "Saved Games",
        "0db7e03f-fc29-4dc6-9020-ff41b59e513a": "Recorded TV",
        "b2c5e279-7add-439f-b28c-c41fe1bbf672": "Camera Roll",
    ]

    /// Auto-detects `.lnk` vs `.url` from magic header and filename, then parses safely.
    public static func parse(
        data: Data,
        fileName: String = "shortcut.lnk",
        maxBytes: Int = defaultMaxBytes
    ) throws -> LnkPreviewModel {
        guard data.count <= maxBytes else {
            throw LnkParseError.fileTooLarge(size: data.count, limit: maxBytes)
        }
        let bytes = [UInt8](data)
        if hasLnkSignature(bytes) {
            return try parseLnk(bytes: bytes, fileName: fileName, maxBytes: maxBytes)
        }
        if fileName.lowercased().hasSuffix(".url") || looksLikeUrlShortcut(bytes) {
            return try parseUrl(bytes: bytes, fileName: fileName, maxBytes: maxBytes)
        }
        throw LnkParseError.invalidHeader
    }

    /// Parses a binary Windows Shell Link (`.lnk`) following MS-SHLLINK.
    public static func parseLnk(
        data: Data,
        fileName: String = "shortcut.lnk",
        maxBytes: Int = defaultMaxBytes
    ) throws -> LnkPreviewModel {
        guard data.count <= maxBytes else {
            throw LnkParseError.fileTooLarge(size: data.count, limit: maxBytes)
        }
        return try parseLnk(bytes: [UInt8](data), fileName: fileName, maxBytes: maxBytes)
    }

    /// Parses an INI-formatted Windows Internet Shortcut (`.url`).
    public static func parseUrl(
        data: Data,
        fileName: String = "shortcut.url",
        maxBytes: Int = defaultMaxBytes
    ) throws -> LnkPreviewModel {
        guard data.count <= maxBytes else {
            throw LnkParseError.fileTooLarge(size: data.count, limit: maxBytes)
        }
        return try parseUrl(bytes: [UInt8](data), fileName: fileName, maxBytes: maxBytes)
    }

    // MARK: - Internal .lnk Parser

    private static func hasLnkSignature(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= lnkSignature.count else { return false }
        for i in 0 ..< lnkSignature.count where bytes[i] != lnkSignature[i] {
            return false
        }
        return true
    }

    private static func parseLnk(
        bytes: [UInt8],
        fileName: String,
        maxBytes: Int
    ) throws -> LnkPreviewModel {
        guard bytes.count <= maxBytes else {
            throw LnkParseError.fileTooLarge(size: bytes.count, limit: maxBytes)
        }
        guard bytes.count >= 76, hasLnkSignature(bytes) else {
            throw LnkParseError.invalidHeader
        }

        let file = ByteSlice(bytes: bytes, start: 0, count: bytes.count)
        let flags = try file.uint32(at: 20)
        let attrs = try file.uint32(at: 24)
        let createdRaw = try file.uint64(at: 28)
        let accessedRaw = try file.uint64(at: 36)
        let modifiedRaw = try file.uint64(at: 44)
        let targetSize = try file.uint32(at: 52)
        let iconIndex = try file.int32(at: 56)
        let showCommand = try file.uint32(at: 60)
        let hotKeyRaw = try file.uint16(at: 64)

        let createdUtc = formatFiletimeUtc(createdRaw)
        let accessedUtc = formatFiletimeUtc(accessedRaw)
        let modifiedUtc = formatFiletimeUtc(modifiedRaw)

        let runAsAdmin = (flags & 0x0000_2000) != 0
        let isDirectory = (attrs & 0x0000_0010) != 0

        var sources = TargetSources()
        var target = ""
        var description = ""
        var relativePath = ""
        var workingDir = ""
        var arguments = ""
        var iconLocation = ""

        var pos = 76

        // 1. LinkTargetIDList
        if (flags & 0x0000_0001) != 0 {
            let idListLen = Int(try file.uint16(at: pos))
            let idListBlock = try file.sub(offset: pos + 2, length: idListLen)
            let parsed = try parseIdList(idListBlock)
            if !parsed.path.isEmpty {
                sources.idList = parsed.path
            }
            if let root = parsed.rootFolder {
                sources.rootFolder = root
            }
            pos += 2 + idListLen
        }

        // 2. LinkInfo
        if (flags & 0x0000_0002) != 0 {
            let infoSize = Int(try file.uint32(at: pos))
            guard infoSize >= 28 else {
                throw LnkParseError.invalidStructure("LinkInfo size \(infoSize) is smaller than 28 bytes.")
            }
            let infoBlock = try file.sub(offset: pos, length: infoSize)
            let infoParsed = try parseLinkInfo(infoBlock, into: &sources)
            if !infoParsed.isEmpty {
                sources.linkInfo = infoParsed
                if (flags & 0x0000_0100) == 0 { // Not ForceNoLinkInfo
                    target = infoParsed
                }
            }
            pos += infoSize
        }

        // 3. StringData (HasName, HasRelativePath, HasWorkingDir, HasArguments, HasIconLocation)
        let isUnicode = (flags & 0x0000_0080) != 0
        let stringBits: [UInt32] = [0x04, 0x08, 0x10, 0x20, 0x40]
        var stringValues = Array(repeating: "", count: 5)
        for (idx, bit) in stringBits.enumerated() where (flags & bit) != 0 {
            let charCount = Int(try file.uint16(at: pos))
            let byteCount = charCount * (isUnicode ? 2 : 1)
            let strBlock = try file.sub(offset: pos + 2, length: byteCount)
            stringValues[idx] = strBlock.decodeText(wide: isUnicode)
            pos += 2 + byteCount
        }
        description = stringValues[0]
        relativePath = stringValues[1]
        workingDir = stringValues[2]
        arguments = stringValues[3]
        iconLocation = stringValues[4]

        if !relativePath.isEmpty {
            sources.relativePath = relativePath
        }
        if target.isEmpty {
            if let idPath = sources.idList, !idPath.isEmpty {
                target = idPath
            } else if !relativePath.isEmpty {
                target = relativePath
            } else if let li = sources.linkInfo, !li.isEmpty {
                target = li
            }
        }

        // 4. ExtraData blocks terminated by TerminalBlock (< 4 bytes, typically 0x00000000)
        var tracker: TrackerForensics?
        var knownFolder: String?
        var shimLayer: String?
        var consoleCodePage: UInt32?
        var blockCount = 0

        while true {
            let blockSize = Int(try file.uint32(at: pos))
            if blockSize < 4 {
                pos += 4
                break
            }
            guard blockSize >= 8, blockCount < 4096 else {
                throw LnkParseError.invalidStructure("Invalid or excessive ExtraData block.")
            }
            blockCount += 1
            let block = try file.sub(offset: pos, length: blockSize)
            let sig = try block.uint32(at: 4)
            pos += blockSize

            switch sig {
            case 0xA000_0001: // EnvironmentVariableDataBlock
                if let envPath = parseEnvBlockString(block), !envPath.isEmpty {
                    sources.envTarget = envPath
                    let preferEnv = (flags & 0x0200_0000) != 0
                    if target.isEmpty || preferEnv {
                        target = envPath
                    }
                }
            case 0xA000_0007: // IconEnvironmentDataBlock
                if let envIcon = parseEnvBlockString(block), !envIcon.isEmpty {
                    sources.envIcon = envIcon
                    if iconLocation.isEmpty {
                        iconLocation = envIcon
                    }
                }
            case 0xA000_0003: // TrackerDataBlock
                if block.count >= 96 {
                    tracker = try parseTrackerBlock(block)
                }
            case 0xA000_0004: // ConsoleFEDataBlock
                if block.count >= 12 {
                    consoleCodePage = try block.uint32(at: 8)
                }
            case 0xA000_0008: // ShimDataBlock
                if block.count > 8 {
                    let s = try block.terminatedString(at: 8, wide: true).text
                    if !s.isEmpty { shimLayer = s }
                }
            case 0xA000_000B: // KnownFolderDataBlock
                if block.count >= 24 {
                    let guid = try block.guid(at: 8)
                    knownFolder = folderDisplayName(guid)
                }
            case 0xA000_000C: // VistaAndAboveIDListDataBlock
                if block.count > 8, sources.idList == nil {
                    let sub = try block.sub(offset: 8, length: block.count - 8)
                    if let parsed = try? parseIdList(sub), !parsed.path.isEmpty {
                        sources.idList = parsed.path
                        if target.isEmpty { target = parsed.path }
                    }
                }
            default:
                break
            }
        }

        // 5. Trailing overlay detection
        var overlay: OverlayInfo?
        if pos < bytes.count {
            let tailSlice = Array(bytes[pos ..< bytes.count])
            overlay = OverlayInfo(
                offset: pos,
                size: tailSlice.count,
                magicDescription: detectOverlayMagic(tailSlice),
                sha256: sha256Hex(tailSlice)
            )
        }

        let effective = buildEffectiveCommand(target: target, arguments: arguments)
        let audit = scanLnkSecurity(
            fileName: fileName,
            target: target,
            arguments: arguments,
            workingDir: workingDir,
            iconLocation: iconLocation,
            envIcon: sources.envIcon,
            showCommand: showCommand,
            runAsAdmin: runAsAdmin,
            overlay: overlay
        )

        return LnkPreviewModel(
            kind: .lnk,
            fileName: fileName,
            fileSize: bytes.count,
            fileSha256: sha256Hex(bytes),
            target: target,
            effectiveCommand: effective,
            arguments: arguments,
            workingDir: workingDir,
            description: description,
            relativePath: relativePath,
            iconLocation: iconLocation,
            iconIndex: iconIndex,
            windowMode: formatWindowMode(showCommand),
            showCommand: showCommand,
            hotKey: formatHotKey(hotKeyRaw),
            hotKeyRaw: hotKeyRaw,
            runAsAdmin: runAsAdmin,
            isDirectory: isDirectory,
            flagsRaw: flags,
            flagNames: decodeBitFlags(flags, labels: linkFlagLabels),
            attributesRaw: attrs,
            attributeNames: decodeBitFlags(attrs, labels: fileAttributeLabels),
            targetSize: targetSize,
            createdUtc: createdUtc,
            accessedUtc: accessedUtc,
            modifiedUtc: modifiedUtc,
            sources: sources,
            tracker: tracker,
            overlay: overlay,
            knownFolder: knownFolder,
            shimLayer: shimLayer,
            consoleCodePage: consoleCodePage,
            extraUrlFields: [],
            audit: audit
        )
    }

    // MARK: - Target IDList Parser

    private static func parseIdList(_ list: ByteSlice) throws -> (path: String, rootFolder: String?) {
        guard list.count <= 65535 else {
            throw LnkParseError.invalidStructure("Oversized target ID list.")
        }
        var volume = ""
        var longPath = ""
        var rootFolder: String?
        var pos = 0

        while true {
            let itemLen = Int(try list.uint16(at: pos))
            if itemLen == 0 {
                guard pos + 2 == list.count else {
                    throw LnkParseError.invalidStructure("Unexpected data after IDList terminator.")
                }
                break
            }
            guard itemLen >= 3 else {
                throw LnkParseError.invalidStructure("Invalid ItemID length \(itemLen).")
            }
            let item = try list.sub(offset: pos, length: itemLen)
            pos += itemLen
            let itemType = try item.uint8(at: 2)

            switch itemType & 0x70 {
            case 0x10: // Root folder
                if itemLen >= 20 {
                    let guid = try item.guid(at: 4)
                    rootFolder = folderDisplayName(guid)
                }
            case 0x20: // Volume / Drive
                if (itemType & 0x01) != 0, itemLen > 3 {
                    volume = try item.terminatedString(at: 3, wide: false).text
                }
            case 0x40: // Network location
                if itemLen > 5 {
                    let location = try item.terminatedString(at: 5, wide: false).text
                    if location.hasPrefix("\\\\") {
                        volume = location
                    }
                }
            case 0x30: // File / Directory entry
                guard itemLen >= 15 else { break }
                let wideName = (itemType & 0x04) != 0
                let primary = try item.terminatedString(at: 14, wide: wideName)
                var fullName = primary.text

                // Scan Beef0004 extension block for Unicode long filename
                var extPos = primary.nextOffset + (primary.nextOffset % 2)
                while extPos + 8 <= itemLen {
                    let extSize = Int(try item.uint16(at: extPos))
                    if extSize < 8 || extSize > itemLen - extPos {
                        break
                    }
                    let ext = try item.sub(offset: extPos, length: extSize)
                    extPos += extSize

                    let version = try ext.uint16(at: 2)
                    let extSig = try ext.uint32(at: 4)
                    if extSig == 0xBEEF_0004 && version >= 3 {
                        var strOffset = version >= 7 ? 36 : 18
                        if strOffset + 2 <= extSize {
                            strOffset += 2
                            if version >= 8 { strOffset += 4 }
                            if version >= 9 { strOffset += 4 }
                            if strOffset + 2 <= extSize {
                                if let unicodeLong = try? ext.terminatedString(at: strOffset, wide: true).text,
                                   !unicodeLong.isEmpty {
                                    fullName = unicodeLong
                                }
                            }
                        }
                    }
                }
                longPath = joinWindowsPath(longPath, fullName)
            default:
                break
            }
        }

        return (joinWindowsPath(volume, longPath), rootFolder)
    }

    // MARK: - LinkInfo Parser

    private static func parseLinkInfo(_ info: ByteSlice, into sources: inout TargetSources) throws -> String {
        let headerSize = Int(try info.uint32(at: 4))
        let infoFlags = try info.uint32(at: 8)
        guard (headerSize == 28 || headerSize >= 36), headerSize <= info.count else {
            throw LnkParseError.invalidStructure("Invalid LinkInfo header size \(headerSize).")
        }

        let commonSuffix = try info.readLinkInfoPath(
            ansiField: 24,
            unicodeField: headerSize >= 36 ? 32 : nil,
            minimumOffset: headerSize
        )
        if !commonSuffix.isEmpty {
            sources.commonSuffix = commonSuffix
        }

        var local = ""
        var share = ""

        if (infoFlags & 0x01) != 0 {
            let volOffset = Int(try info.uint32(at: 12))
            guard volOffset >= headerSize else {
                throw LnkParseError.invalidStructure("VolumeID offset before LinkInfo header end.")
            }
            let volSize = Int(try info.uint32(at: volOffset))
            guard volSize >= 16 else {
                throw LnkParseError.invalidStructure("Invalid VolumeID size.")
            }
            let vol = try info.sub(offset: volOffset, length: volSize)
            let driveTypeIdx = Int(try vol.uint32(at: 4))
            sources.driveType = driveTypeIdx < driveTypeNames.count ? driveTypeNames[driveTypeIdx] : "Unknown"
            let serial = try vol.uint32(at: 8)
            sources.volumeSerial = formatHex32(serial)

            let labelOffset = Int(try vol.uint32(at: 12))
            let wideLabel = (labelOffset == 20)
            let volLabel = try vol.readLinkInfoPath(
                ansiField: 12,
                unicodeField: wideLabel ? 16 : nil,
                minimumOffset: wideLabel ? 20 : 16
            )
            if !volLabel.isEmpty {
                sources.volumeLabel = volLabel
            }

            _ = try info.readLinkInfoPath(
                ansiField: 16,
                unicodeField: nil,
                minimumOffset: headerSize
            )
            local = try info.readLinkInfoPath(
                ansiField: 16,
                unicodeField: headerSize >= 36 ? 28 : nil,
                minimumOffset: headerSize
            )
        }

        if (infoFlags & 0x02) != 0 {
            let netOffset = Int(try info.uint32(at: 20))
            guard netOffset >= headerSize else {
                throw LnkParseError.invalidStructure("CommonNetworkRelativeLink offset invalid.")
            }
            let netSize = Int(try info.uint32(at: netOffset))
            guard netSize >= 20 else {
                throw LnkParseError.invalidStructure("Invalid CommonNetworkRelativeLink size.")
            }
            let net = try info.sub(offset: netOffset, length: netSize)
            let netNameOffset = Int(try net.uint32(at: 8))
            let wideNet = netNameOffset > 20
            share = try net.readLinkInfoPath(
                ansiField: 8,
                unicodeField: wideNet ? 20 : nil,
                minimumOffset: wideNet ? 28 : 20
            )
            if !share.isEmpty {
                sources.networkShare = share
            }
        }

        let base = local.isEmpty ? share : local
        return joinWindowsPath(base, commonSuffix)
    }

    // MARK: - ExtraData Helpers

    private static func parseEnvBlockString(_ block: ByteSlice) -> String? {
        if block.count >= 788, let wideSlice = try? block.sub(offset: 268, length: 520) {
            if let s = try? wideSlice.terminatedString(at: 0, wide: true).text, !s.isEmpty {
                return s
            }
        }
        if block.count >= 268, let ansiSlice = try? block.sub(offset: 8, length: 260) {
            if let s = try? ansiSlice.terminatedString(at: 0, wide: false).text, !s.isEmpty {
                return s
            }
        }
        return nil
    }

    private static func parseTrackerBlock(_ block: ByteSlice) throws -> TrackerForensics {
        let machineSlice = try block.sub(offset: 16, length: 16)
        let machineId: String
        if let zeroIdx = machineSlice.firstZeroByte() {
            machineId = try machineSlice.sub(offset: 0, length: zeroIdx).decodeText(wide: false)
        } else {
            machineId = machineSlice.decodeText(wide: false)
        }

        let droidVol = try block.guid(at: 32)
        let droidObj = try block.guid(at: 48)
        let birthVol = try block.guid(at: 64)
        let birthObj = try block.guid(at: 80)

        let objV1 = decodeUuidV1(droidObj)
        let birthV1 = decodeUuidV1(birthObj)

        return TrackerForensics(
            machineId: machineId.trimmingCharacters(in: .controlCharacters),
            droidVolume: droidVol.bracedString,
            droidObject: droidObj.bracedString,
            birthVolume: birthVol.bracedString,
            birthObject: birthObj.bracedString,
            macAddress: objV1?.macAddress,
            birthMacAddress: birthV1?.macAddress,
            macIsMulticastOrLocal: objV1?.multicastOrLocal ?? birthV1?.multicastOrLocal ?? false,
            createdUtc: objV1?.timestampUtc,
            birthCreatedUtc: birthV1?.timestampUtc,
            clockSequence: objV1?.clockSequence ?? birthV1?.clockSequence
        )
    }

    // MARK: - .url INI Parser

    private static func looksLikeUrlShortcut(_ bytes: [UInt8]) -> Bool {
        guard !bytes.isEmpty else { return false }
        let prefix = decodeUrlText(Array(bytes.prefix(512))).lowercased()
        return prefix.contains("[internetshortcut]")
    }

    private static func parseUrl(
        bytes: [UInt8],
        fileName: String,
        maxBytes: Int
    ) throws -> LnkPreviewModel {
        guard bytes.count <= maxBytes else {
            throw LnkParseError.fileTooLarge(size: bytes.count, limit: maxBytes)
        }
        guard !bytes.isEmpty else {
            throw LnkParseError.invalidHeader
        }
        let text = decodeUrlText(bytes)
        let lines = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)

        var inInternetShortcut = false
        var sawSection = false
        var url = ""
        var iconFile = ""
        var iconIndex: Int32 = 0
        var workingDir = ""
        var hotKeyRaw: UInt16 = 0
        var showCommand: UInt32 = 1
        var modifiedStr: String?
        var extraFields: [KeyValueField] = []

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix(";") || line.hasPrefix("#") {
                continue
            }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                let sec = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces).lowercased()
                inInternetShortcut = (sec == "internetshortcut")
                if inInternetShortcut { sawSection = true }
                continue
            }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            if !inInternetShortcut && sawSection {
                extraFields.append(KeyValueField(key: key, value: value))
                continue
            }

            switch key.lowercased() {
            case "url":
                url = value
            case "iconfile":
                iconFile = value
            case "iconindex":
                iconIndex = Int32(value) ?? 0
            case "workingdirectory":
                workingDir = value
            case "hotkey":
                if value.lowercased().hasPrefix("0x") {
                    hotKeyRaw = UInt16(value.dropFirst(2), radix: 16) ?? 0
                } else {
                    hotKeyRaw = UInt16(value) ?? 0
                }
            case "showcommand":
                showCommand = UInt32(value) ?? 1
            case "modified":
                modifiedStr = decodeUrlModifiedHex(value) ?? value
            default:
                extraFields.append(KeyValueField(key: key, value: value))
            }
        }

        guard sawSection || !url.isEmpty else {
            throw LnkParseError.invalidHeader
        }
        guard !url.isEmpty else {
            throw LnkParseError.invalidStructure("Missing URL= entry in [InternetShortcut].")
        }

        let audit = scanUrlSecurity(
            fileName: fileName,
            url: url,
            iconFile: iconFile,
            workingDir: workingDir
        )

        return LnkPreviewModel(
            kind: .url,
            fileName: fileName,
            fileSize: bytes.count,
            fileSha256: sha256Hex(bytes),
            target: url,
            effectiveCommand: url,
            arguments: "",
            workingDir: workingDir,
            description: "",
            relativePath: "",
            iconLocation: iconFile,
            iconIndex: iconIndex,
            windowMode: formatWindowMode(showCommand),
            showCommand: showCommand,
            hotKey: formatHotKey(hotKeyRaw),
            hotKeyRaw: hotKeyRaw,
            runAsAdmin: false,
            isDirectory: false,
            flagsRaw: 0,
            flagNames: [],
            attributesRaw: 0,
            attributeNames: [],
            targetSize: 0,
            createdUtc: nil,
            accessedUtc: nil,
            modifiedUtc: modifiedStr,
            sources: TargetSources(),
            tracker: nil,
            overlay: nil,
            knownFolder: nil,
            shimLayer: nil,
            consoleCodePage: nil,
            extraUrlFields: extraFields,
            audit: audit
        )
    }

    private static func decodeUrlText(_ bytes: [UInt8]) -> String {
        if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF {
            return String(decoding: bytes.dropFirst(3), as: UTF8.self)
        }
        if bytes.count >= 2, bytes[0] == 0xFF, bytes[1] == 0xFE {
            var units: [UInt16] = []
            var i = 2
            while i + 1 < bytes.count {
                units.append(UInt16(bytes[i]) | (UInt16(bytes[i + 1]) << 8))
                i += 2
            }
            return String(decoding: units, as: UTF16.self)
        }
        if bytes.count >= 2, bytes[0] == 0xFE, bytes[1] == 0xFF {
            var units: [UInt16] = []
            var i = 2
            while i + 1 < bytes.count {
                units.append((UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1]))
                i += 2
            }
            return String(decoding: units, as: UTF16.self)
        }
        if let utf8 = String(bytes: bytes, encoding: .utf8) {
            return utf8
        }
        return String(bytes: bytes, encoding: .windowsCP1252) ?? String(decoding: bytes, as: UTF8.self)
    }

    /// Windows `.url` Modified= stores an 8-byte little-endian FILETIME (+ optional checksum byte) in hex.
    private static func decodeUrlModifiedHex(_ hex: String) -> String? {
        let cleaned = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == 16 || cleaned.count == 18 else { return nil }
        let chars = Array(cleaned)
        var raw: UInt64 = 0
        for byteIdx in 0 ..< 8 {
            let pair = String([chars[byteIdx * 2], chars[byteIdx * 2 + 1]])
            guard let b = UInt8(pair, radix: 16) else { return nil }
            raw |= UInt64(b) << (byteIdx * 8)
        }
        return formatFiletimeUtc(raw)
    }

    // MARK: - Security Scanner

    private static let highRiskLolbins: Set<String> = [
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe",
        "wmic.exe", "forfiles.exe", "pcalua.exe", "conhost.exe", "bash.exe", "wsl.exe",
        "curl.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
        "cmstp.exe", "hh.exe", "odbcconf.exe", "mavinject.exe", "control.exe",
        "schtasks.exe", "sc.exe", "ssh.exe", "tar.exe", "ftp.exe", "syncappvpublishingserver.exe",
    ]

    private static let scriptExtensions: Set<String> = [
        "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "scr", "pif", "cpl", "jar",
    ]

    private static let documentExtensions: Set<String> = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "zip", "rar", "7z",
    ]

    private static let masqueradeIconHints: [String] = [
        "pdf", "acrobat", "foxit", "winword", "excel", "powerpnt", "wordpad",
        "notepad.exe", "shell32.dll", "imageres.dll", "zipfldr.dll", "ddores.dll",
    ]

    private static func scanLnkSecurity(
        fileName: String,
        target: String,
        arguments: String,
        workingDir: String,
        iconLocation: String,
        envIcon: String?,
        showCommand: UInt32,
        runAsAdmin: Bool,
        overlay: OverlayInfo?
    ) -> SecurityAudit {
        var findings: [SecurityFinding] = []
        var score = 0

        func add(_ severity: RiskLevel, _ weight: Int, _ ruleId: String, _ title: String, _ detail: String) {
            findings.append(SecurityFinding(severity: severity, ruleId: ruleId, title: title, detail: detail))
            score += weight
        }

        // 1. CVE-2025-9491 Whitespace / Control-Character Padding
        let wsStats = analyzeWhitespacePadding(arguments)
        if wsStats.isSuspicious {
            let trimmedPreview = String(wsStats.strippedPayload.prefix(140))
            add(
                .critical, 45, "CVE-2025-9491",
                "Argument Whitespace Padding (CVE-2025-9491)",
                "Arguments contain \(wsStats.totalWhitespace) whitespace/control characters (max run: \(wsStats.maxRun), control chars: \(wsStats.controlWhitespaceCount)), commonly used to hide commands outside the Windows Properties dialog. Revealed payload: \(trimmedPreview)"
            )
        }

        // 2. LOLBins & Script Target Detection
        let targetBase = windowsBaseName(target).lowercased()
        let targetExt = fileExtension(targetBase)
        let targetLower = target.lowercased()
        let isComSpec = targetLower.contains("%comspec%")
        let isLolbin = highRiskLolbins.contains(targetBase) || isComSpec
        let isScriptTarget = scriptExtensions.contains(targetExt)

        if isLolbin {
            if !arguments.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                add(
                    .high, 30, "LOLBIN-TARGET",
                    "Living-off-the-Land Binary with Arguments",
                    "Executes system binary '\(isComSpec ? "%ComSpec%" : targetBase)' with command-line arguments."
                )
            } else {
                add(
                    .low, 10, "LOLBIN-TARGET",
                    "System Interpreter Target",
                    "Points to system command interpreter '\(isComSpec ? "%ComSpec%" : targetBase)'."
                )
            }
        } else if isScriptTarget {
            add(
                .high, 25, "SCRIPT-TARGET",
                "Executable Script Target",
                "Points directly to a script or executable file type (.\(targetExt)): \(targetBase)"
            )
        }

        // 3. PowerShell / Command Obfuscation & Download Cradles
        let normalizedArgs = collapseWhitespace(arguments).lowercased()
        let combinedLower = (targetLower + " " + normalizedArgs)
        var psSignals: [String] = []
        if matchesAny(normalizedArgs, patterns: [
            "-enc ", "-encodedcommand", "-ec ", "frombase64string",
        ]) || hasEncodedFlagWithPayload(normalizedArgs) {
            psSignals.append("Base64/encoded command")
        }
        if matchesAny(normalizedArgs, patterns: [
            "-w hidden", "-windowstyle hidden", "-windowstyle h", "-win hidden",
            "-nop", "-noprofile", "-ep bypass", "-executionpolicy bypass", "-exec bypass",
        ]) {
            psSignals.append("hidden/bypass PowerShell flags")
        }
        if matchesAny(combinedLower, patterns: [
            "invoke-expression", " iex ", "iex(", "invoke-webrequest", "invoke-restmethod",
            "downloadstring", "downloadfile", "net.webclient", "start-bitstransfer",
            "urlcache", "mshta http", "mshta https",
        ]) {
            psSignals.append("remote download/eval cradle")
        }
        if matchesAny(normalizedArgs, patterns: ["http://", "https://", "ftp://"]) && (isLolbin || isScriptTarget) {
            psSignals.append("URL in command arguments")
        }
        let caretCount = arguments.filter { $0 == "^" }.count
        if caretCount >= 4 {
            psSignals.append("cmd.exe caret (^) obfuscation")
        }
        let backtickCount = arguments.filter { $0 == "`" }.count
        if backtickCount >= 4 {
            psSignals.append("PowerShell backtick obfuscation")
        }

        if !psSignals.isEmpty {
            let critical = psSignals.count >= 2 || psSignals.contains("Base64/encoded command") || psSignals.contains("remote download/eval cradle")
            add(
                critical ? .critical : .high,
                critical ? 40 : 25,
                "PS-OBFUSCATION",
                "Obfuscated or Remote Execution Payload",
                "Detected suspicious command indicators: \(psSignals.joined(separator: ", "))."
            )
        }

        // 4. NTLM / Remote Icon Leak
        let iconCandidates = [iconLocation, envIcon ?? ""].filter { !$0.isEmpty }
        for icon in iconCandidates {
            if isRemotePath(icon) {
                add(
                    .high, 35, "NTLM-UNC-ICON",
                    "Remote Icon Path (NTLM Hash Leak Risk)",
                    "Icon location '\(icon)' points to a remote SMB/WebDAV/HTTP host. Windows Explorer automatically contacts remote icon paths when rendering a folder, potentially leaking Net-NTLMv2 credentials."
                )
                break
            }
        }

        // 5. Remote / UNC Target
        if isRemotePath(target) {
            add(
                .high, 30, "NTLM-UNC-TARGET",
                "Remote Network Target",
                "Shortcut target points to a remote UNC/SMB/HTTP path: \(target)"
            )
        }

        // 6. Icon Masquerading / Double Extension
        let isExecOrScript = isLolbin || isScriptTarget || targetExt == "exe" || targetExt == "dll"
        var masqReasons: [String] = []
        if isExecOrScript {
            let lowerIcon = iconLocation.lowercased()
            if !lowerIcon.isEmpty && masqueradeIconHints.contains(where: { lowerIcon.contains($0) }) {
                if !lowerIcon.contains(targetBase) || lowerIcon.contains("shell32.dll") || lowerIcon.contains("imageres.dll") {
                    masqReasons.append("executable/script uses document or shell icon '\(windowsBaseName(iconLocation))'")
                }
            }
            if hasDoubleDocumentExtension(fileName) {
                masqReasons.append("filename '\(fileName)' mimics a document extension before .lnk")
            }
        }
        if !masqReasons.isEmpty {
            add(
                .high, 25, "ICON-MASQUERADE",
                "Icon or Filename Masquerading",
                masqReasons.joined(separator: "; ") + "."
            )
        }

        // 7. Trailing Overlay / Appended Payload
        if let ov = overlay, ov.size > 0 {
            let isDangerousMagic = ov.magicDescription.contains("PE") ||
                ov.magicDescription.contains("ZIP") ||
                ov.magicDescription.contains("RAR") ||
                ov.magicDescription.contains("7-Zip") ||
                ov.magicDescription.contains("Script") ||
                ov.magicDescription.contains("Cabinet") ||
                ov.magicDescription.contains("PDF")
            if isDangerousMagic {
                add(
                    .critical, 40, "TRAILING-OVERLAY",
                    "Appended Payload Overlay Detected",
                    "\(ov.size) bytes appended after MS-SHLLINK TerminalBlock at offset 0x\(String(ov.offset, radix: 16)) — identified as \(ov.magicDescription). Frequently used by multi-stage LNK droppers."
                )
            } else if ov.magicDescription == "Zero-byte Padding" {
                add(
                    .low, 10, "TRAILING-OVERLAY",
                    "Trailing Zero-Byte Padding",
                    "\(ov.size) zero bytes appended after MS-SHLLINK TerminalBlock at offset 0x\(String(ov.offset, radix: 16))."
                )
            } else {
                add(
                    .high, 30, "TRAILING-OVERLAY",
                    "Trailing Overlay Data Detected",
                    "\(ov.size) trailing bytes appended after MS-SHLLINK TerminalBlock at offset 0x\(String(ov.offset, radix: 16)) (\(ov.magicDescription))."
                )
            }
        }

        // 8. Hidden / Minimized Window
        if showCommand == 0 || showCommand == 2 || showCommand == 6 || showCommand == 7 {
            let sev: RiskLevel = (isLolbin || isScriptTarget) ? .medium : .low
            add(
                sev, sev == .medium ? 15 : 5, "HIDDEN-WINDOW",
                "Minimized or Hidden Window Launch",
                "ShowCommand is set to \(formatWindowMode(showCommand)) (\(showCommand)), which hides execution activity from the user."
            )
        }

        // 9. RunAsUser (UAC Elevation)
        if runAsAdmin {
            add(
                .medium, 15, "RUN-AS-ADMIN",
                "Requests Administrator Privileges",
                "LinkFlag RunAsUser (0x00002000) is set; launching this shortcut triggers a UAC elevation prompt."
            )
        }

        // 10. Suspicious Working Directory (UNC)
        if isRemotePath(workingDir) {
            add(
                .medium, 15, "NTLM-UNC-WORKDIR",
                "Remote Working Directory",
                "Working directory references a remote network location: \(workingDir)"
            )
        }

        return finalizeAudit(findings: findings, rawScore: score)
    }

    private static func scanUrlSecurity(
        fileName: String,
        url: String,
        iconFile: String,
        workingDir: String
    ) -> SecurityAudit {
        var findings: [SecurityFinding] = []
        var score = 0

        func add(_ severity: RiskLevel, _ weight: Int, _ ruleId: String, _ title: String, _ detail: String) {
            findings.append(SecurityFinding(severity: severity, ruleId: ruleId, title: title, detail: detail))
            score += weight
        }

        let trimmedUrl = url.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerUrl = trimmedUrl.lowercased()

        if lowerUrl.hasPrefix("file://") || lowerUrl.hasPrefix("\\\\") {
            let remote = lowerUrl.hasPrefix("\\\\") || lowerUrl.hasPrefix("file://\\\\") ||
                lowerUrl.hasPrefix("file:////") ||
                (lowerUrl.hasPrefix("file://") && !lowerUrl.hasPrefix("file:///"))
            add(
                remote ? .critical : .high,
                remote ? 45 : 30,
                "URL-FILE-PROTOCOL",
                remote ? "Remote File / SMB URI in .url Shortcut" : "Local File Execution URI in .url Shortcut",
                "Internet Shortcut points to '\(trimmedUrl)' using a file/UNC path rather than a web page."
            )
        } else if let colon = lowerUrl.firstIndex(of: ":") {
            let scheme = String(lowerUrl[..<colon])
            let dangerousSchemes: Set<String> = [
                "ms-msdt", "search-ms", "javascript", "vbscript", "data", "mhtml",
                "shell", "ms-officecmd", "smb", "ldap", "ldaps", "ms-appinstaller",
            ]
            if dangerousSchemes.contains(scheme) {
                add(
                    .critical, 45, "URL-DANGEROUS-SCHEME",
                    "Dangerous URI Scheme (\(scheme):)",
                    "Shortcut invokes non-web URI handler '\(scheme):', commonly abused for code execution or credential capture."
                )
            } else if scheme != "http" && scheme != "https" && scheme != "mailto" {
                add(
                    .medium, 15, "URL-UNCOMMON-SCHEME",
                    "Non-HTTP URI Scheme (\(scheme):)",
                    "Shortcut uses custom URI handler '\(scheme):'."
                )
            }
        }

        if isRemotePath(iconFile) {
            add(
                .high, 35, "NTLM-UNC-ICON",
                "Remote IconFile Path (NTLM Hash Leak Risk)",
                "IconFile '\(iconFile)' points to a remote UNC/SMB/WebDAV/HTTP resource, which Windows Explorer fetches automatically."
            )
        }

        if isRemotePath(workingDir) {
            add(
                .medium, 15, "NTLM-UNC-WORKDIR",
                "Remote WorkingDirectory in .url",
                "WorkingDirectory references a remote path: \(workingDir)"
            )
        }

        if hasDoubleDocumentExtension(fileName) && (lowerUrl.hasPrefix("file:") || lowerUrl.hasPrefix("\\\\")) {
            add(
                .high, 25, "ICON-MASQUERADE",
                "Double Extension Masquerading",
                "Filename '\(fileName)' mimics a document while pointing to a file/UNC target."
            )
        }

        return finalizeAudit(findings: findings, rawScore: score)
    }

    private static func finalizeAudit(findings: [SecurityFinding], rawScore: Int) -> SecurityAudit {
        let sorted = findings.sorted { lhs, rhs in
            if lhs.severity != rhs.severity { return lhs.severity > rhs.severity }
            return lhs.ruleId < rhs.ruleId
        }
        let maxLevel = sorted.first?.severity ?? .clean
        return SecurityAudit(level: maxLevel, score: min(100, rawScore), findings: sorted)
    }

    // MARK: - Whitespace / Pattern Helpers

    private struct WhitespaceStats {
        let totalWhitespace: Int
        let maxRun: Int
        let leadingWhitespace: Int
        let controlWhitespaceCount: Int
        let strippedPayload: String
        let isSuspicious: Bool
    }

    private static func analyzeWhitespacePadding(_ text: String) -> WhitespaceStats {
        guard !text.isEmpty else {
            return WhitespaceStats(
                totalWhitespace: 0, maxRun: 0, leadingWhitespace: 0,
                controlWhitespaceCount: 0, strippedPayload: "", isSuspicious: false
            )
        }
        var totalWs = 0
        var currentRun = 0
        var maxRun = 0
        var leadingWs = 0
        var seenNonWs = false
        var controlWs = 0

        for scalar in text.unicodeScalars {
            let isControlWs = scalar == "\n" || scalar == "\r" || scalar == "\t" ||
                scalar == "\u{000B}" || scalar == "\u{000C}" || scalar == "\u{001C}" ||
                scalar == "\u{001D}" || scalar == "\u{001E}" || scalar == "\u{001F}"
            let isWs = isControlWs || scalar == " " || scalar == "\u{00A0}" ||
                CharacterSet.whitespacesAndNewlines.contains(scalar)
            if isWs {
                totalWs += 1
                currentRun += 1
                if currentRun > maxRun { maxRun = currentRun }
                if !seenNonWs { leadingWs += 1 }
                if isControlWs { controlWs += 1 }
            } else {
                seenNonWs = true
                currentRun = 0
            }
        }

        let stripped = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let ratio = Double(totalWs) / Double(max(1, text.unicodeScalars.count))
        let hasPayload = !stripped.isEmpty
        let suspicious = hasPayload && (
            maxRun >= 20 ||
            (totalWs >= 40 && ratio >= 0.40) ||
            controlWs >= 4 ||
            (text.count > 260 && leadingWs >= 10)
        )
        return WhitespaceStats(
            totalWhitespace: totalWs,
            maxRun: maxRun,
            leadingWhitespace: leadingWs,
            controlWhitespaceCount: controlWs,
            strippedPayload: collapseWhitespace(stripped),
            isSuspicious: suspicious
        )
    }

    private static func collapseWhitespace(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(min(s.count, 512))
        var inWs = false
        for ch in s {
            if ch.isWhitespace || ch.isNewline {
                if !inWs {
                    out.append(" ")
                    inWs = true
                }
            } else {
                out.append(ch)
                inWs = false
            }
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    private static func matchesAny(_ haystack: String, patterns: [String]) -> Bool {
        patterns.contains { haystack.contains($0) }
    }

    private static func hasEncodedFlagWithPayload(_ lowerArgs: String) -> Bool {
        let tokens = lowerArgs.split(separator: " ")
        for i in 0 ..< tokens.count {
            let t = tokens[i]
            if (t == "-e" || t == "/e" || t == "-en" || t == "-enc" || t == "-ec" || t == "-encodedcommand"),
               i + 1 < tokens.count {
                let next = tokens[i + 1]
                if next.count >= 16 && next.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "+" || $0 == "/" || $0 == "=" }) {
                    return true
                }
            }
        }
        return false
    }

    private static func isRemotePath(_ path: String) -> Bool {
        let p = path.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return p.hasPrefix("\\\\") || p.hasPrefix("//") ||
            p.hasPrefix("http://") || p.hasPrefix("https://") ||
            p.hasPrefix("file://\\\\") || p.hasPrefix("file:////")
    }

    private static func windowsBaseName(_ path: String) -> String {
        let cleaned = path.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        let parts = cleaned.split { $0 == "\\" || $0 == "/" }
        return String(parts.last ?? "")
    }

    private static func fileExtension(_ name: String) -> String {
        guard let dot = name.lastIndex(of: ".") else { return "" }
        return String(name[name.index(after: dot)...]).lowercased()
    }

    private static func hasDoubleDocumentExtension(_ fileName: String) -> Bool {
        let lower = fileName.lowercased()
        let stem: String
        if lower.hasSuffix(".lnk") {
            stem = String(lower.dropLast(4))
        } else if lower.hasSuffix(".url") {
            stem = String(lower.dropLast(4))
        } else {
            return false
        }
        let innerExt = fileExtension(stem)
        return documentExtensions.contains(innerExt)
    }

    // MARK: - Formatting & Forensic Decoders

    public static func buildEffectiveCommand(target: String, arguments: String) -> String {
        let trimmedTarget = target.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTarget.isEmpty else {
            return arguments.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let quotedTarget: String
        if trimmedTarget.contains(" ") && !(trimmedTarget.hasPrefix("\"") && trimmedTarget.hasSuffix("\"")) {
            quotedTarget = "\"\(trimmedTarget)\""
        } else {
            quotedTarget = trimmedTarget
        }
        let trimmedArgs = arguments.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedArgs.isEmpty {
            return quotedTarget
        }
        return "\(quotedTarget) \(collapseWhitespace(trimmedArgs))"
    }

    public static func formatWindowMode(_ show: UInt32) -> String {
        switch show {
        case 0: return "Hidden"
        case 1: return "Normal"
        case 2, 6, 7: return "Minimized"
        case 3: return "Maximized"
        default: return "Normal (\(show))"
        }
    }

    public static func formatHotKey(_ code: UInt16) -> String {
        if code == 0 { return "None" }
        var parts: [String] = []
        if (code & 0x0200) != 0 { parts.append("Ctrl") }
        if (code & 0x0400) != 0 { parts.append("Alt") }
        if (code & 0x0100) != 0 { parts.append("Shift") }
        let key = code & 0x00FF
        if (key >= 48 && key <= 57) || (key >= 65 && key <= 90) {
            if let scalar = UnicodeScalar(Int(key)) {
                parts.append(String(Character(scalar)))
            }
        } else if key >= 112 && key <= 135 {
            parts.append("F\(key - 111)")
        } else if key == 144 {
            parts.append("Num Lock")
        } else if key == 145 {
            parts.append("Scroll Lock")
        } else {
            parts.append(String(format: "0x%02X", key))
        }
        return parts.joined(separator: " + ")
    }

    private static func decodeBitFlags(_ mask: UInt32, labels: [String]) -> [String] {
        var result: [String] = []
        for (i, label) in labels.enumerated() where (mask & (UInt32(1) << i)) != 0 {
            result.append(label)
        }
        return result
    }

    private static func folderDisplayName(_ guid: RawGuid) -> String {
        if let name = knownFolderNames[guid.plainLowercase] {
            return "\(name) \(guid.bracedString)"
        }
        return guid.bracedString
    }

    private static func joinWindowsPath(_ a: String, _ b: String) -> String {
        if a.isEmpty { return b }
        if b.isEmpty { return a }
        if a.hasSuffix("\\") && b.hasPrefix("\\") {
            return String(a.dropLast()) + b
        }
        if !a.hasSuffix("\\") && !b.hasPrefix("\\") {
            return a + "\\" + b
        }
        return a + b
    }

    private static func formatHex32(_ n: UInt32) -> String {
        String(format: "0x%08x", n)
    }

    /// Converts Windows FILETIME (100-ns intervals since 1601-01-01 UTC) to ISO-8601 UTC string.
    public static func formatFiletimeUtc(_ raw: UInt64) -> String? {
        guard raw != 0 else { return nil }
        let ticksInMs = raw / 10_000
        guard ticksInMs <= UInt64(Int64.max) else { return nil }
        let unixMs = Int64(ticksInMs) - 11_644_473_600_000
        return formatUnixMillisecondsUtc(unixMs)
    }

    private struct UuidV1Decoded {
        let macAddress: String
        let multicastOrLocal: Bool
        let timestampUtc: String?
        let clockSequence: Int
    }

    /// Decodes RFC 4122 UUIDv1 timestamp, clock sequence, and 48-bit node (MAC address).
    private static func decodeUuidV1(_ guid: RawGuid) -> UuidV1Decoded? {
        let version = (guid.data3 >> 12) & 0x0F
        guard version == 1 else { return nil }
        // Variant check (RFC 4122: top two bits of clock_seq_hi_and_reserved == 10b)
        guard (guid.data4[0] & 0xC0) == 0x80 else { return nil }

        let timeLow = UInt64(guid.data1)
        let timeMid = UInt64(guid.data2)
        let timeHi = UInt64(guid.data3 & 0x0FFF)
        let ticks100ns = (timeHi << 48) | (timeMid << 32) | timeLow

        // Offset from Gregorian UUIDv1 epoch (1582-10-15) to Unix epoch (1970-01-01) is 12,219,292,800 s
        let uuidEpochToUnixMs: Int64 = 12_219_292_800_000
        let msSinceUuidEpoch = ticks100ns / 10_000
        let timestampUtc: String?
        if msSinceUuidEpoch <= UInt64(Int64.max) {
            timestampUtc = formatUnixMillisecondsUtc(Int64(msSinceUuidEpoch) - uuidEpochToUnixMs)
        } else {
            timestampUtc = nil
        }

        let clockSeq = (Int(guid.data4[0] & 0x3F) << 8) | Int(guid.data4[1])
        let mac = String(
            format: "%02X:%02X:%02X:%02X:%02X:%02X",
            guid.data4[2], guid.data4[3], guid.data4[4],
            guid.data4[5], guid.data4[6], guid.data4[7]
        )
        let multicastOrLocal = (guid.data4[2] & 0x03) != 0

        return UuidV1Decoded(
            macAddress: mac,
            multicastOrLocal: multicastOrLocal,
            timestampUtc: timestampUtc,
            clockSequence: clockSeq
        )
    }

    /// Thread-safe, exact integer civil calendar UTC formatting (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
    private static func formatUnixMillisecondsUtc(_ unixMs: Int64) -> String? {
        let msPerDay: Int64 = 86_400_000
        var days = unixMs / msPerDay
        var rem = unixMs % msPerDay
        if rem < 0 {
            rem += msPerDay
            days -= 1
        }
        // Civil-from-days (Howard Hinnant's algorithm)
        let z = days + 719_468
        let era = (z >= 0 ? z : z - 146_096) / 146_097
        let doe = z - era * 146_097
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365
        let y = yoe + era * 400
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let day = doy - (153 * mp + 2) / 5 + 1
        let month = mp < 10 ? mp + 3 : mp - 9
        let year = y + (month <= 2 ? 1 : 0)

        guard year >= 1582 && year <= 9999 else { return nil }

        let hour = rem / 3_600_000
        let minute = (rem % 3_600_000) / 60_000
        let second = (rem % 60_000) / 1_000
        let millis = rem % 1_000

        return String(
            format: "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld.%03lldZ",
            year, month, day, hour, minute, second, millis
        )
    }

    private static func detectOverlayMagic(_ bytes: [UInt8]) -> String {
        guard !bytes.isEmpty else { return "Empty" }
        if bytes.allSatisfy({ $0 == 0 }) {
            return "Zero-byte Padding"
        }
        func startsWith(_ sig: [UInt8]) -> Bool {
            bytes.count >= sig.count && Array(bytes[0 ..< sig.count]) == sig
        }
        if startsWith([0x4D, 0x5A]) { return "PE / Windows Executable (MZ)" }
        if startsWith([0x50, 0x4B, 0x03, 0x04]) || startsWith([0x50, 0x4B, 0x05, 0x06]) {
            return "ZIP Archive (PK)"
        }
        if startsWith([0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]) { return "RAR Archive" }
        if startsWith([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) { return "7-Zip Archive" }
        if startsWith([0x25, 0x50, 0x44, 0x46, 0x2D]) { return "PDF Document" }
        if startsWith([0x1F, 0x8B, 0x08]) { return "GZIP Compressed Stream" }
        if startsWith([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            return "OLE2 / Office Compound Document"
        }
        if startsWith([0x4D, 0x53, 0x43, 0x46]) { return "Microsoft Cabinet (CAB)" }
        if startsWith([0x7F, 0x45, 0x4C, 0x46]) { return "ELF Executable" }
        if startsWith([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) { return "PNG Image" }
        if startsWith([0xFF, 0xD8, 0xFF]) { return "JPEG Image" }

        let sample = String(decoding: bytes.prefix(256), as: UTF8.self).lowercased()
        if sample.contains("@echo") || sample.contains("powershell") || sample.contains("<script") ||
            sample.contains("<html") || sample.contains("wscript") || sample.contains("createobject") {
            return "Embedded Script / Text Payload"
        }
        return "Unknown Binary Overlay"
    }

    private static func sha256Hex(_ bytes: [UInt8]) -> String {
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: bytes)
        return digest.map { String(format: "%02x", $0) }.joined()
        #else
        return ""
        #endif
    }
}

// MARK: - Bounds-Checked Binary Reader Helpers

private struct RawGuid {
    let data1: UInt32
    let data2: UInt16
    let data3: UInt16
    let data4: [UInt8] // 8 bytes

    var plainLowercase: String {
        String(
            format: "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            data1, data2, data3,
            data4[0], data4[1],
            data4[2], data4[3], data4[4], data4[5], data4[6], data4[7]
        )
    }

    var bracedString: String {
        "{\(plainLowercase)}"
    }
}

private struct ByteSlice {
    let bytes: [UInt8]
    let start: Int
    let count: Int

    func sub(offset: Int, length: Int) throws -> ByteSlice {
        guard offset >= 0, length >= 0, offset <= count, length <= count - offset else {
            throw LnkParseError.truncatedStructure("Requested slice [\(offset)..<\(offset + length)] out of bounds (\(count)).")
        }
        return ByteSlice(bytes: bytes, start: start + offset, count: length)
    }

    func uint8(at offset: Int) throws -> UInt8 {
        guard offset >= 0, offset < count else {
            throw LnkParseError.truncatedStructure("Unexpected EOF reading UInt8 at \(offset).")
        }
        return bytes[start + offset]
    }

    func uint16(at offset: Int) throws -> UInt16 {
        guard offset >= 0, offset <= count - 2 else {
            throw LnkParseError.truncatedStructure("Unexpected EOF reading UInt16 at \(offset).")
        }
        let b0 = UInt16(bytes[start + offset])
        let b1 = UInt16(bytes[start + offset + 1])
        return b0 | (b1 << 8)
    }

    func uint32(at offset: Int) throws -> UInt32 {
        guard offset >= 0, offset <= count - 4 else {
            throw LnkParseError.truncatedStructure("Unexpected EOF reading UInt32 at \(offset).")
        }
        let b0 = UInt32(bytes[start + offset])
        let b1 = UInt32(bytes[start + offset + 1])
        let b2 = UInt32(bytes[start + offset + 2])
        let b3 = UInt32(bytes[start + offset + 3])
        return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }

    func int32(at offset: Int) throws -> Int32 {
        Int32(bitPattern: try uint32(at: offset))
    }

    func uint64(at offset: Int) throws -> UInt64 {
        let lo = UInt64(try uint32(at: offset))
        let hi = UInt64(try uint32(at: offset + 4))
        return lo | (hi << 32)
    }

    func guid(at offset: Int) throws -> RawGuid {
        guard offset >= 0, offset <= count - 16 else {
            throw LnkParseError.truncatedStructure("Unexpected EOF reading GUID at \(offset).")
        }
        let d1 = try uint32(at: offset)
        let d2 = try uint16(at: offset + 4)
        let d3 = try uint16(at: offset + 6)
        let tail = Array(bytes[(start + offset + 8) ..< (start + offset + 16)])
        return RawGuid(data1: d1, data2: d2, data3: d3, data4: tail)
    }

    func firstZeroByte() -> Int? {
        for i in 0 ..< count where bytes[start + i] == 0 {
            return i
        }
        return nil
    }

    func decodeText(wide: Bool) -> String {
        guard count > 0 else { return "" }
        if wide {
            var units: [UInt16] = []
            units.reserveCapacity(count / 2)
            var i = 0
            while i + 1 < count {
                let u = UInt16(bytes[start + i]) | (UInt16(bytes[start + i + 1]) << 8)
                units.append(u)
                i += 2
            }
            return String(decoding: units, as: UTF16.self)
        } else {
            let slice = Array(bytes[start ..< (start + count)])
            return String(bytes: slice, encoding: .windowsCP1252)
                ?? String(bytes: slice, encoding: .isoLatin1)
                ?? String(decoding: slice, as: UTF8.self)
        }
    }

    func terminatedString(at offset: Int, wide: Bool) throws -> (text: String, nextOffset: Int) {
        let step = wide ? 2 : 1
        var end = offset
        while true {
            guard end - offset < 1024 * 1024 else {
                throw LnkParseError.invalidStructure("Excessively long null-terminated string.")
            }
            if wide {
                if try uint16(at: end) == 0 { break }
            } else {
                if try uint8(at: end) == 0 { break }
            }
            end += step
        }
        let textSlice = try sub(offset: offset, length: end - offset)
        return (textSlice.decodeText(wide: wide), end + step)
    }

    func readLinkInfoPath(ansiField: Int, unicodeField: Int?, minimumOffset: Int) throws -> String {
        let unicodeOffset = try unicodeField.map { Int(try uint32(at: $0)) } ?? 0
        let chosenOffset = unicodeOffset != 0 ? unicodeOffset : Int(try uint32(at: ansiField))
        guard chosenOffset >= minimumOffset else {
            throw LnkParseError.invalidStructure("LinkInfo string offset \(chosenOffset) below minimum \(minimumOffset).")
        }
        return try terminatedString(at: chosenOffset, wide: unicodeOffset != 0).text
    }
}
