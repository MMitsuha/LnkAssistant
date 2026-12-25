import Foundation

/// Renders a parsed `LnkPreviewModel` into a self-contained, sandbox-safe HTML5 preview card.
/// Supports macOS light and dark appearance via `@media (prefers-color-scheme: dark)` and
/// strictly escapes every untrusted shortcut field to prevent HTML/script injection.
public enum PreviewRenderer {
    public static func htmlEscape(_ input: String) -> String {
        var out = ""
        out.reserveCapacity(input.count + 16)
        for scalar in input.unicodeScalars {
            switch scalar {
            case "&": out.append("&amp;")
            case "<": out.append("&lt;")
            case ">": out.append("&gt;")
            case "\"": out.append("&quot;")
            case "'": out.append("&#39;")
            case "\0": out.append("&#9216;")
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    public static func renderHTML(_ model: LnkPreviewModel) -> String {
        let riskClass = cssRiskClass(model.audit.level)
        let riskLabel = model.audit.level == .clean
            ? "CLEAN"
            : "\(model.audit.level.displayName.uppercased()) RISK · \(model.audit.score)/100"

        var body = ""

        // Top header bar
        body += """
        <header class="card-header">
          <div class="title-group">
            <span class="kind-pill">\(htmlEscape(model.kind.shortBadge))</span>
            <div>
              <h1 class="file-title">\(htmlEscape(model.fileName))</h1>
              <div class="subtitle">\(htmlEscape(model.kind.rawValue)) · \(formatByteCount(model.fileSize))</div>
            </div>
          </div>
          <span class="risk-badge \(riskClass)">\(htmlEscape(riskLabel))</span>
        </header>
        """

        // Security audit section
        body += renderSecuritySection(model.audit)

        // Effective command section
        let cmdDisplay = model.effectiveCommand.isEmpty ? "(No target or command resolved)" : model.effectiveCommand
        var cmdBadges = ""
        if model.runAsAdmin {
            cmdBadges += "<span class=\"mini-tag tag-warn\">Run as Administrator</span>"
        }
        if model.showCommand == 0 || model.showCommand == 2 || model.showCommand == 6 || model.showCommand == 7 {
            cmdBadges += "<span class=\"mini-tag tag-warn\">Window: \(htmlEscape(model.windowMode))</span>"
        }
        if model.isDirectory {
            cmdBadges += "<span class=\"mini-tag tag-neutral\">Directory</span>"
        }
        body += """
        <section class="panel">
          <div class="section-head">
            <h2>Effective Command</h2>
            <div class="tag-row">\(cmdBadges)</div>
          </div>
          <pre class="cmd-box"><code>\(htmlEscape(cmdDisplay))</code></pre>
        </section>
        """

        // Core metadata grid
        var coreRows: [(String, String, Bool)] = [
            ("Target", model.target.isEmpty ? "—" : model.target, true),
        ]
        if !model.arguments.isEmpty {
            let argNote = "\(model.arguments)"
            coreRows.append(("Arguments (\(model.arguments.count) chars)", argNote, true))
        }
        if !model.workingDir.isEmpty {
            coreRows.append(("Working Directory", model.workingDir, true))
        }
        if !model.description.isEmpty {
            coreRows.append(("Description", model.description, false))
        }
        if !model.relativePath.isEmpty {
            coreRows.append(("Relative Path", model.relativePath, true))
        }
        if !model.iconLocation.isEmpty || model.iconIndex != 0 {
            let iconText = model.iconLocation.isEmpty
                ? "Index \(model.iconIndex)"
                : "\(model.iconLocation) (index \(model.iconIndex))"
            coreRows.append(("Icon Location", iconText, true))
        }
        coreRows.append(("Window Mode", model.windowMode, false))
        if model.hotKey != "None" {
            coreRows.append(("Hotkey", model.hotKey, false))
        }
        if model.kind == .lnk {
            coreRows.append(("Run as Admin", model.runAsAdmin ? "Yes (RunAsUser flag set)" : "No", false))
            if model.targetSize > 0 {
                coreRows.append(("Target Size", formatByteCount(Int(model.targetSize)), false))
            }
            if !model.attributeNames.isEmpty {
                coreRows.append(("Attributes", model.attributeNames.joined(separator: ", "), false))
            }
        }
        for extra in model.extraUrlFields {
            coreRows.append((extra.key, extra.value, true))
        }
        body += renderKeyValuePanel(title: "Shortcut Details", rows: coreRows)

        // Timestamps
        var timeRows: [(String, String, Bool)] = []
        if let c = model.createdUtc { timeRows.append(("Created (UTC)", c, true)) }
        if let m = model.modifiedUtc { timeRows.append(("Modified (UTC)", m, true)) }
        if let a = model.accessedUtc { timeRows.append(("Accessed (UTC)", a, true)) }
        if !timeRows.isEmpty {
            body += renderKeyValuePanel(title: "Timestamps", rows: timeRows)
        }

        // Target Resolution Sources (.lnk)
        var sourceRows: [(String, String, Bool)] = []
        if let li = model.sources.linkInfo { sourceRows.append(("LinkInfo Path", li, true)) }
        if let id = model.sources.idList { sourceRows.append(("Target IDList", id, true)) }
        if let rf = model.sources.rootFolder { sourceRows.append(("Root Folder", rf, false)) }
        if let envT = model.sources.envTarget { sourceRows.append(("Env Target (0xA0000001)", envT, true)) }
        if let envI = model.sources.envIcon { sourceRows.append(("Env Icon (0xA0000007)", envI, true)) }
        if let share = model.sources.networkShare { sourceRows.append(("Network Share", share, true)) }
        if let drive = model.sources.driveType {
            var volSummary = drive
            if let ser = model.sources.volumeSerial { volSummary += " · Serial \(ser)" }
            if let lbl = model.sources.volumeLabel { volSummary += " · \"\(lbl)\"" }
            sourceRows.append(("Volume Info", volSummary, true))
        }
        if let kf = model.knownFolder { sourceRows.append(("Known Folder", kf, false)) }
        if let shim = model.shimLayer { sourceRows.append(("Compatibility Shim", shim, true)) }
        if let cp = model.consoleCodePage { sourceRows.append(("Console Code Page", String(cp), true)) }
        if !sourceRows.isEmpty {
            body += renderKeyValuePanel(title: "Target Sources & Extra Blocks", rows: sourceRows)
        }

        // Forensics section (Tracker, Overlay, Hashes, Flags)
        body += renderForensicsSection(model)

        body += """
        <footer class="card-footer">
          Static inspection by LnkAssistant Quick Look — shortcut target was never executed or accessed.
        </footer>
        """

        return wrapHTMLDocument(title: model.fileName, body: body)
    }

    public static func renderErrorHTML(fileName: String, message: String) -> String {
        let body = """
        <header class="card-header">
          <div class="title-group">
            <span class="kind-pill">ERR</span>
            <div>
              <h1 class="file-title">\(htmlEscape(fileName))</h1>
              <div class="subtitle">Unable to parse shortcut</div>
            </div>
          </div>
          <span class="risk-badge risk-high">PARSE ERROR</span>
        </header>
        <section class="panel">
          <div class="finding finding-high">
            <div class="finding-head">
              <span class="sev-pill risk-high">INVALID</span>
              <strong>Malformed or unsupported shortcut file</strong>
            </div>
            <p class="finding-detail">\(htmlEscape(message))</p>
          </div>
        </section>
        <footer class="card-footer">
          Static inspection by LnkAssistant Quick Look — file was not executed.
        </footer>
        """
        return wrapHTMLDocument(title: fileName, body: body)
    }

    // MARK: - Private Section Builders

    private static func renderSecuritySection(_ audit: SecurityAudit) -> String {
        if audit.findings.isEmpty {
            return """
            <section class="panel clean-banner">
              <span class="clean-dot"></span>
              <span>No static security warnings detected (no CVE-2025-9491 padding, LOLBins, NTLM icon leaks, or trailing overlays).</span>
            </section>
            """
        }

        var cards = ""
        for finding in audit.findings {
            let cls = cssRiskClass(finding.severity)
            cards += """
            <div class="finding finding-\(cls)">
              <div class="finding-head">
                <span class="sev-pill \(cls)">\(htmlEscape(finding.severity.displayName.uppercased()))</span>
                <code class="rule-id">\(htmlEscape(finding.ruleId))</code>
                <strong class="finding-title">\(htmlEscape(finding.title))</strong>
              </div>
              <p class="finding-detail">\(htmlEscape(finding.detail))</p>
            </div>
            """
        }

        return """
        <section class="panel">
          <div class="section-head">
            <h2>Security Warnings (\(audit.findings.count))</h2>
          </div>
          <div class="findings-list">
            \(cards)
          </div>
        </section>
        """
    }

    private static func renderForensicsSection(_ model: LnkPreviewModel) -> String {
        var rows: [(String, String, Bool)] = []

        if let tr = model.tracker {
            if !tr.machineId.isEmpty {
                rows.append(("Tracker Machine ID", tr.machineId, true))
            }
            if let mac = tr.macAddress {
                let note = tr.macIsMulticastOrLocal ? " (locally administered / multicast)" : " (OUI hardware MAC)"
                rows.append(("Tracker MAC (UUIDv1)", mac + note, true))
            }
            if let bmac = tr.birthMacAddress, bmac != tr.macAddress {
                rows.append(("Birth MAC (UUIDv1)", bmac, true))
            }
            if let ts = tr.createdUtc {
                rows.append(("Tracker Timestamp (UTC)", ts, true))
            }
            if let bts = tr.birthCreatedUtc, bts != tr.createdUtc {
                rows.append(("Birth Timestamp (UTC)", bts, true))
            }
            if let seq = tr.clockSequence {
                rows.append(("UUIDv1 Clock Sequence", String(seq), true))
            }
            rows.append(("Droid Volume / Object", "\(tr.droidVolume) / \(tr.droidObject)", true))
            if tr.birthObject != tr.droidObject || tr.birthVolume != tr.droidVolume {
                rows.append(("Birth Volume / Object", "\(tr.birthVolume) / \(tr.birthObject)", true))
            }
        }

        if let ov = model.overlay {
            let summary = "\(ov.size) bytes at offset 0x\(String(ov.offset, radix: 16)) · \(ov.magicDescription)"
            rows.append(("Trailing Overlay", summary, true))
            if !ov.sha256.isEmpty {
                rows.append(("Overlay SHA-256", ov.sha256, true))
            }
        }

        if !model.fileSha256.isEmpty {
            rows.append(("File SHA-256", model.fileSha256, true))
        }
        if model.kind == .lnk {
            let flagsHex = String(format: "0x%08x", model.flagsRaw)
            let flagsDesc = model.flagNames.isEmpty ? flagsHex : "\(flagsHex) (\(model.flagNames.joined(separator: ", ")))"
            rows.append(("Link Flags", flagsDesc, true))
        }

        return renderKeyValuePanel(title: "Forensics & Integrity", rows: rows)
    }

    private static func renderKeyValuePanel(title: String, rows: [(String, String, Bool)]) -> String {
        var rowsHTML = ""
        for (key, value, mono) in rows {
            let valueClass = mono ? "kv-value mono" : "kv-value"
            rowsHTML += """
            <div class="kv-row">
              <div class="kv-key">\(htmlEscape(key))</div>
              <div class="\(valueClass)">\(htmlEscape(value))</div>
            </div>
            """
        }
        return """
        <section class="panel">
          <div class="section-head">
            <h2>\(htmlEscape(title))</h2>
          </div>
          <div class="kv-grid">
            \(rowsHTML)
          </div>
        </section>
        """
    }

    private static func cssRiskClass(_ level: RiskLevel) -> String {
        switch level {
        case .clean: return "risk-clean"
        case .low: return "risk-low"
        case .medium: return "risk-medium"
        case .high: return "risk-high"
        case .critical: return "risk-critical"
        }
    }

    private static func formatByteCount(_ count: Int) -> String {
        if count < 1024 { return "\(count) B" }
        let kb = Double(count) / 1024.0
        if kb < 1024.0 { return String(format: "%.1f KB (%d B)", kb, count) }
        return String(format: "%.2f MB (%d B)", kb / 1024.0, count)
    }

    private static func wrapHTMLDocument(title: String, body: String) -> String {
        """
        <!DOCTYPE html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
          <title>\(htmlEscape(title)) — LnkAssistant Preview</title>
          <style>
            :root {
              color-scheme: light dark;
              --bg: #f5f5f7;
              --surface: #ffffff;
              --surface-alt: #f2f4f8;
              --border: rgba(0, 0, 0, 0.10);
              --text: #1d1d1f;
              --muted: #6e6e73;
              --code-bg: #1e222a;
              --code-text: #f3f6fb;
              --clean-bg: rgba(24, 134, 75, 0.12);
              --clean-fg: #157347;
              --low-bg: rgba(13, 110, 253, 0.12);
              --low-fg: #0a58ca;
              --medium-bg: rgba(217, 119, 6, 0.14);
              --medium-fg: #b45309;
              --high-bg: rgba(234, 88, 12, 0.14);
              --high-fg: #c2410c;
              --critical-bg: rgba(220, 38, 38, 0.14);
              --critical-fg: #b91c1c;
            }
            @media (prefers-color-scheme: dark) {
              :root {
                --bg: #1c1c1e;
                --surface: #262629;
                --surface-alt: #2f2f34;
                --border: rgba(255, 255, 255, 0.12);
                --text: #f5f5f7;
                --muted: #a1a1a6;
                --code-bg: #14161b;
                --code-text: #eef2ff;
                --clean-bg: rgba(52, 211, 153, 0.16);
                --clean-fg: #6ee7b7;
                --low-bg: rgba(96, 165, 250, 0.18);
                --low-fg: #93c5fd;
                --medium-bg: rgba(251, 191, 36, 0.18);
                --medium-fg: #fcd34d;
                --high-bg: rgba(251, 146, 60, 0.20);
                --high-fg: #fdba74;
                --critical-bg: rgba(248, 113, 113, 0.22);
                --critical-fg: #fca5a5;
              }
            }
            * { box-sizing: border-box; }
            body {
              margin: 0;
              padding: 18px 20px 24px;
              background: var(--bg);
              color: var(--text);
              font: 13px/1.45 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", sans-serif;
              -webkit-font-smoothing: antialiased;
            }
            .container {
              max-width: 820px;
              margin: 0 auto;
              display: flex;
              flex-direction: column;
              gap: 12px;
            }
            .card-header {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 12px;
              background: var(--surface);
              border: 1px solid var(--border);
              border-radius: 12px;
              padding: 14px 16px;
            }
            .title-group {
              display: flex;
              align-items: center;
              gap: 12px;
              min-width: 0;
            }
            .kind-pill {
              display: inline-flex;
              align-items: center;
              justify-content: center;
              font: 700 11px/1 ui-monospace, "SF Mono", Menlo, monospace;
              padding: 6px 9px;
              border-radius: 8px;
              background: var(--surface-alt);
              border: 1px solid var(--border);
              color: var(--text);
              flex-shrink: 0;
            }
            .file-title {
              margin: 0;
              font-size: 16px;
              font-weight: 600;
              word-break: break-word;
            }
            .subtitle {
              color: var(--muted);
              font-size: 12px;
              margin-top: 2px;
            }
            .risk-badge {
              display: inline-flex;
              align-items: center;
              padding: 5px 10px;
              border-radius: 999px;
              font-size: 11px;
              font-weight: 700;
              letter-spacing: 0.03em;
              white-space: nowrap;
              flex-shrink: 0;
            }
            .risk-clean { background: var(--clean-bg); color: var(--clean-fg); }
            .risk-low { background: var(--low-bg); color: var(--low-fg); }
            .risk-medium { background: var(--medium-bg); color: var(--medium-fg); }
            .risk-high { background: var(--high-bg); color: var(--high-fg); }
            .risk-critical { background: var(--critical-bg); color: var(--critical-fg); }
            .panel {
              background: var(--surface);
              border: 1px solid var(--border);
              border-radius: 12px;
              padding: 12px 16px;
            }
            .clean-banner {
              display: flex;
              align-items: center;
              gap: 10px;
              font-size: 12.5px;
              color: var(--clean-fg);
              background: var(--clean-bg);
              border-color: transparent;
            }
            .clean-dot {
              width: 8px;
              height: 8px;
              border-radius: 50%;
              background: var(--clean-fg);
              flex-shrink: 0;
            }
            .section-head {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 8px;
              margin-bottom: 10px;
            }
            .section-head h2 {
              margin: 0;
              font-size: 11.5px;
              font-weight: 700;
              text-transform: uppercase;
              letter-spacing: 0.06em;
              color: var(--muted);
            }
            .tag-row {
              display: flex;
              flex-wrap: wrap;
              gap: 6px;
            }
            .mini-tag {
              font-size: 11px;
              font-weight: 600;
              padding: 2px 8px;
              border-radius: 6px;
            }
            .tag-warn { background: var(--medium-bg); color: var(--medium-fg); }
            .tag-neutral { background: var(--surface-alt); color: var(--muted); }
            .cmd-box {
              margin: 0;
              padding: 11px 13px;
              border-radius: 8px;
              background: var(--code-bg);
              color: var(--code-text);
              font: 12.5px/1.5 ui-monospace, "SF Mono", Menlo, monospace;
              white-space: pre-wrap;
              word-break: break-all;
              overflow-x: auto;
            }
            .findings-list {
              display: flex;
              flex-direction: column;
              gap: 8px;
            }
            .finding {
              border-radius: 9px;
              padding: 10px 12px;
              border: 1px solid var(--border);
              background: var(--surface-alt);
            }
            .finding-risk-critical { border-left: 3px solid var(--critical-fg); }
            .finding-risk-high { border-left: 3px solid var(--high-fg); }
            .finding-risk-medium { border-left: 3px solid var(--medium-fg); }
            .finding-risk-low { border-left: 3px solid var(--low-fg); }
            .finding-head {
              display: flex;
              align-items: center;
              flex-wrap: wrap;
              gap: 7px;
            }
            .sev-pill {
              font-size: 10px;
              font-weight: 700;
              padding: 2px 6px;
              border-radius: 5px;
              letter-spacing: 0.04em;
            }
            .rule-id {
              font: 600 11px/1 ui-monospace, "SF Mono", Menlo, monospace;
              padding: 2px 6px;
              border-radius: 5px;
              background: var(--surface);
              border: 1px solid var(--border);
              color: var(--muted);
            }
            .finding-title { font-size: 13px; }
            .finding-detail {
              margin: 6px 0 0;
              font-size: 12px;
              color: var(--muted);
              word-break: break-word;
            }
            .kv-grid {
              display: flex;
              flex-direction: column;
            }
            .kv-row {
              display: grid;
              grid-template-columns: 170px 1fr;
              gap: 12px;
              padding: 6px 0;
              border-bottom: 1px solid var(--border);
            }
            .kv-row:last-child { border-bottom: none; padding-bottom: 0; }
            .kv-row:first-child { padding-top: 0; }
            .kv-key {
              color: var(--muted);
              font-weight: 500;
              font-size: 12px;
            }
            .kv-value {
              font-size: 12.5px;
              word-break: break-word;
            }
            .mono {
              font-family: ui-monospace, "SF Mono", Menlo, monospace;
              font-size: 12px;
              word-break: break-all;
            }
            .card-footer {
              text-align: center;
              font-size: 11px;
              color: var(--muted);
              padding-top: 4px;
            }
          </style>
        </head>
        <body>
          <main class="container">
            \(body)
          </main>
        </body>
        </html>
        """
    }
}
