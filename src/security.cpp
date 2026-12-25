#include "security.h"
#include <QRegularExpression>
#include <QSet>
#include <algorithm>

namespace lnk {
namespace {

bool isPaddingWhitespace(QChar ch) {
  const ushort u = ch.unicode();
  return u == ' ' || u == '\t' || u == '\r' || u == '\n' || u == 0x000B ||
         u == 0x000C || u == 0x00A0 || u == 0x1680 ||
         (u >= 0x2000 && u <= 0x200B) || u == 0x2028 || u == 0x2029 ||
         u == 0x202F || u == 0x205F || u == 0x3000 || u == 0xFEFF;
}

bool isControlWhitespace(QChar ch) {
  const ushort u = ch.unicode();
  return u == '\r' || u == '\n' || u == 0x000B || u == 0x000C;
}

QString stripQuotes(QString s) {
  s = s.trimmed();
  while (s.size() >= 2 &&
         ((s.startsWith('"') && s.endsWith('"')) ||
          (s.startsWith('\'') && s.endsWith('\'')))) {
    s = s.mid(1, s.size() - 2).trimmed();
  }
  return s;
}

QString extractBaseName(const QString &rawPath) {
  QString s = stripQuotes(rawPath);
  s.replace('/', '\\');
  while (s.endsWith('\\'))
    s.chop(1);
  if (s.isEmpty())
    return {};
  const qsizetype slash = s.lastIndexOf('\\');
  return slash >= 0 ? s.mid(slash + 1) : s;
}

QString extractExtensionLower(const QString &name) {
  const QString base = extractBaseName(name).toLower();
  const qsizetype dot = base.lastIndexOf('.');
  if (dot <= 0 || dot + 1 >= base.size())
    return {};
  return base.mid(dot);
}

QString normalizeWindowsPath(const QString &rawPath) {
  QString s = stripQuotes(rawPath);
  s.replace('/', '\\');
  if (s.isEmpty())
    return {};
  const bool unc = s.startsWith(QStringLiteral("\\\\"));
  QString out;
  out.reserve(s.size());
  bool prevSlash = false;
  for (qsizetype i = unc ? 2 : 0; i < s.size(); ++i) {
    const QChar c = s[i];
    if (c == '\\') {
      if (!prevSlash)
        out += c;
      prevSlash = true;
    } else {
      out += c;
      prevSlash = false;
    }
  }
  if (unc)
    out.prepend(QStringLiteral("\\\\"));
  while (out.size() > 3 && out.endsWith('\\'))
    out.chop(1);
  if (unc && out.size() > 2 && out.endsWith('\\'))
    out.chop(1);
  return out.toLower();
}

bool isDriveAbsolute(const QString &norm) {
  return norm.size() >= 3 && norm[0] >= 'a' && norm[0] <= 'z' &&
         norm[1] == ':' && norm[2] == '\\';
}

bool isUncPath(const QString &raw) {
  const QString s = stripQuotes(raw);
  return s.startsWith(QStringLiteral("\\\\")) ||
         s.startsWith(QStringLiteral("//"));
}

bool isRemoteIconOrUri(const QString &raw) {
  const QString s = stripQuotes(raw);
  if (s.isEmpty())
    return false;
  if (s.startsWith(QStringLiteral("\\\\")) ||
      s.startsWith(QStringLiteral("//")))
    return true;
  const QString lower = s.toLower();
  return lower.startsWith(QStringLiteral("http://")) ||
         lower.startsWith(QStringLiteral("https://")) ||
         lower.startsWith(QStringLiteral("file://"));
}

const QSet<QString> &lolBinSet() {
  static const QSet<QString> bins = {
      QStringLiteral("powershell.exe"), QStringLiteral("pwsh.exe"),
      QStringLiteral("cmd.exe"),        QStringLiteral("mshta.exe"),
      QStringLiteral("wscript.exe"),    QStringLiteral("cscript.exe"),
      QStringLiteral("rundll32.exe"),   QStringLiteral("regsvr32.exe"),
      QStringLiteral("certutil.exe"),   QStringLiteral("bitsadmin.exe"),
      QStringLiteral("conhost.exe"),    QStringLiteral("forfiles.exe"),
      QStringLiteral("msiexec.exe"),    QStringLiteral("odbcconf.exe"),
      QStringLiteral("installutil.exe"),QStringLiteral("msbuild.exe"),
      QStringLiteral("cmstp.exe"),      QStringLiteral("curl.exe"),
      QStringLiteral("bash.exe"),       QStringLiteral("wsl.exe"),
      QStringLiteral("python.exe"),     QStringLiteral("node.exe"),
  };
  return bins;
}

QString matchLolBin(const QString &path) {
  const QString base = extractBaseName(path).toLower();
  if (base.isEmpty())
    return {};
  const auto &bins = lolBinSet();
  if (bins.contains(base))
    return base;
  if (!base.contains('.') && bins.contains(base + QStringLiteral(".exe")))
    return base + QStringLiteral(".exe");
  return {};
}

bool isExecutableOrScriptTarget(const QString &path) {
  if (!matchLolBin(path).isEmpty())
    return true;
  static const QSet<QString> execExts = {
      QStringLiteral(".exe"), QStringLiteral(".bat"), QStringLiteral(".cmd"),
      QStringLiteral(".vbs"), QStringLiteral(".vbe"), QStringLiteral(".js"),
      QStringLiteral(".jse"), QStringLiteral(".ps1"), QStringLiteral(".hta"),
      QStringLiteral(".com"), QStringLiteral(".scr"), QStringLiteral(".pif"),
      QStringLiteral(".wsf"), QStringLiteral(".msi"),
  };
  return execExts.contains(extractExtensionLower(path));
}

bool isDeceptiveIcon(const QString &iconPath) {
  const QString base = extractBaseName(iconPath).toLower();
  if (base.isEmpty())
    return false;
  if (base == QStringLiteral("shell32.dll") ||
      base == QStringLiteral("shell32") ||
      base == QStringLiteral("imageres.dll") ||
      base == QStringLiteral("imageres") ||
      base == QStringLiteral("zipfldr.dll") ||
      base == QStringLiteral("zipfldr")) {
    return true;
  }
  if (base.contains(QStringLiteral("pdf")) ||
      base.contains(QStringLiteral("word")) ||
      base.contains(QStringLiteral("excel")) ||
      base.contains(QStringLiteral("ppt")) ||
      base.contains(QStringLiteral("xls")) ||
      base.contains(QStringLiteral("acrord")) ||
      base.contains(QStringLiteral("acrobat")) ||
      base.contains(QStringLiteral("powerpnt"))) {
    return true;
  }
  if (base.contains(QStringLiteral("doc")) &&
      !base.contains(QStringLiteral("docker"))) {
    return true;
  }
  return false;
}

QString doubleExtensionDecoy(const QString &fileName) {
  const QString base = extractBaseName(fileName).toLower();
  if (!base.endsWith(QStringLiteral(".lnk")))
    return {};
  const QString inner = base.left(base.size() - 4);
  const QString ext = extractExtensionLower(inner);
  static const QSet<QString> decoyExts = {
      QStringLiteral(".pdf"),  QStringLiteral(".doc"),  QStringLiteral(".docx"),
      QStringLiteral(".xls"),  QStringLiteral(".xlsx"), QStringLiteral(".ppt"),
      QStringLiteral(".pptx"), QStringLiteral(".rtf"),  QStringLiteral(".txt"),
      QStringLiteral(".csv"),  QStringLiteral(".jpg"),  QStringLiteral(".jpeg"),
      QStringLiteral(".png"),  QStringLiteral(".gif"),  QStringLiteral(".bmp"),
      QStringLiteral(".webp"), QStringLiteral(".svg"),  QStringLiteral(".mp3"),
      QStringLiteral(".mp4"),  QStringLiteral(".avi"),  QStringLiteral(".mov"),
      QStringLiteral(".zip"),  QStringLiteral(".rar"),  QStringLiteral(".7z"),
      QStringLiteral(".html"), QStringLiteral(".htm"),
  };
  return decoyExts.contains(ext) ? ext : QString();
}

QString envVariableSuffix(const QString &normPath) {
  // E.g. "%systemroot%\system32\cmd.exe" -> "\system32\cmd.exe"
  if (!normPath.startsWith('%'))
    return {};
  const qsizetype secondPct = normPath.indexOf('%', 1);
  if (secondPct <= 1 || secondPct + 1 >= normPath.size())
    return {};
  return normPath.mid(secondPct + 1);
}

bool pathsConflict(const QString &rawA, const QString &rawB) {
  const QString normA = normalizeWindowsPath(rawA);
  const QString normB = normalizeWindowsPath(rawB);
  if (normA.isEmpty() || normB.isEmpty() || normA == normB)
    return false;

  const QString baseA = extractBaseName(normA);
  const QString baseB = extractBaseName(normB);
  if (baseA.isEmpty() || baseB.isEmpty())
    return false;

  // Different target filenames is always a clear mismatch.
  if (baseA != baseB)
    return true;

  // If either uses 8.3 short-path components, avoid false positives when
  // basenames match.
  if (normA.contains('~') || normB.contains('~'))
    return false;

  const bool envA = normA.contains('%');
  const bool envB = normB.contains('%');
  if (envA && !envB) {
    const QString suffix = envVariableSuffix(normA);
    return !suffix.isEmpty() && !normB.endsWith(suffix);
  }
  if (envB && !envA) {
    const QString suffix = envVariableSuffix(normB);
    return !suffix.isEmpty() && !normA.endsWith(suffix);
  }
  if (envA && envB)
    return false;

  const bool fullA = isDriveAbsolute(normA) || normA.startsWith(QStringLiteral("\\\\"));
  const bool fullB = isDriveAbsolute(normB) || normB.startsWith(QStringLiteral("\\\\"));
  if (fullA && fullB && normA != normB)
    return true;

  return false;
}

QString fallbackOverlayMagic(QByteArrayView bytes) {
  if (bytes.isEmpty())
    return {};
  if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z')
    return QStringLiteral("PE executable (MZ)");
  if (bytes.size() >= 4 && bytes[0] == 'P' && bytes[1] == 'K' &&
      (bytes[2] == 3 || bytes[2] == 5 || bytes[2] == 7))
    return QStringLiteral("ZIP archive");
  if (bytes.size() >= 5 && bytes.startsWith("%PDF-"))
    return QStringLiteral("PDF document");
  if (bytes.size() >= 6 &&
      bytes.startsWith(QByteArrayView("\x37\x7A\xBC\xAF\x27\x1C", 6)))
    return QStringLiteral("7-Zip archive");
  if (bytes.size() >= 7 && bytes.startsWith("Rar!\x1A\x07"))
    return QStringLiteral("RAR archive");
  if (bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0x1F &&
      static_cast<unsigned char>(bytes[1]) == 0x8B)
    return QStringLiteral("GZIP archive");
  if (bytes.size() >= 4 && bytes.startsWith("MSCF"))
    return QStringLiteral("Microsoft CAB archive");
  if (bytes.size() >= 4 && bytes.startsWith("\x7F""ELF"))
    return QStringLiteral("ELF binary");
  if (bytes.size() >= 8 &&
      bytes.startsWith(QByteArrayView("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8)))
    return QStringLiteral("OLE/CFB container");
  if (bytes.startsWith(lnk::signature))
    return QStringLiteral("Embedded Shell Link (LNK)");

  const QByteArray sample = bytes.first(std::min<qsizetype>(bytes.size(), 256))
                                .toByteArray()
                                .trimmed()
                                .toLower();
  if (sample.startsWith("#!") || sample.startsWith("@echo") ||
      sample.contains("<script") || sample.contains("<hta:") ||
      sample.contains("powershell") || sample.contains("function "))
    return QStringLiteral("Embedded script/text payload");

  return {};
}

bool isDangerousOverlayMagic(const QString &magic) {
  if (magic.isEmpty())
    return false;
  const QString m = magic.toLower();
  return m.contains(QStringLiteral("pe")) ||
         m.contains(QStringLiteral("mz")) ||
         m.contains(QStringLiteral("exe")) ||
         m.contains(QStringLiteral("elf")) ||
         m.contains(QStringLiteral("mach-o")) ||
         m.contains(QStringLiteral("zip")) ||
         m.contains(QStringLiteral("7z")) ||
         m.contains(QStringLiteral("7-zip")) ||
         m.contains(QStringLiteral("rar")) ||
         m.contains(QStringLiteral("cab")) ||
         m.contains(QStringLiteral("gzip")) ||
         m.contains(QStringLiteral("pdf")) ||
         m.contains(QStringLiteral("script")) ||
         m.contains(QStringLiteral("powershell")) ||
         m.contains(QStringLiteral("batch")) ||
         m.contains(QStringLiteral("hta")) ||
         m.contains(QStringLiteral("html")) ||
         m.contains(QStringLiteral("ole")) ||
         m.contains(QStringLiteral("msi")) ||
         m.contains(QStringLiteral("lnk")) ||
         m.contains(QStringLiteral("shell"));
}

RiskLevel levelFromScore(int score) {
  if (score >= 80)
    return RiskLevel::Critical;
  if (score >= 50)
    return RiskLevel::High;
  if (score >= 25)
    return RiskLevel::Medium;
  if (score >= 1)
    return RiskLevel::Low;
  return RiskLevel::Clean;
}

} // namespace

QString riskLevelName(RiskLevel level) {
  switch (level) {
  case RiskLevel::Clean:
    return QStringLiteral("Clean");
  case RiskLevel::Low:
    return QStringLiteral("Low");
  case RiskLevel::Medium:
    return QStringLiteral("Medium");
  case RiskLevel::High:
    return QStringLiteral("High");
  case RiskLevel::Critical:
    return QStringLiteral("Critical");
  }
  return QStringLiteral("Clean");
}

AuditReport audit(const Report &report, const QString &fileName,
                  QByteArrayView rawBytes) {
  AuditReport result;
  int totalScore = 0;
  RiskLevel maxScoredSeverity = RiskLevel::Clean;

  auto addFinding = [&](RiskLevel severity, QString ruleId, QString title,
                        QString detail, int weight) {
    result.findings.append(
        Finding{severity, std::move(ruleId), std::move(title), std::move(detail)});
    if (weight > 0) {
      totalScore += weight;
      if (static_cast<int>(severity) > static_cast<int>(maxScoredSeverity))
        maxScoredSeverity = severity;
    }
  };

  const QString &target = report.link.target;
  const QString &args = report.link.arguments;
  const QString trimmedArgs = args.trimmed();

  // 1. ARG-PADDING (CVE-2025-9491 / Properties UI truncation hiding)
  if (!args.isEmpty()) {
    qsizetype maxRun = 0;
    qsizetype currentRun = 0;
    qsizetype leadingWs = 0;
    qsizetype totalWs = 0;
    bool inLeading = true;
    bool hasCtrlWs = false;

    for (QChar ch : args) {
      if (isPaddingWhitespace(ch)) {
        ++totalWs;
        ++currentRun;
        if (currentRun > maxRun)
          maxRun = currentRun;
        if (inLeading)
          ++leadingWs;
        if (isControlWhitespace(ch))
          hasCtrlWs = true;
      } else {
        inLeading = false;
        currentRun = 0;
      }
    }

    const bool longPadded =
        args.size() > 260 &&
        (maxRun >= 4 || leadingWs >= 2 || hasCtrlWs ||
         (totalWs >= 32 && totalWs * 3 >= args.size()));
    if (maxRun >= 16 || leadingWs >= 8 || longPadded) {
      const bool critical =
          maxRun >= 64 ||
          (args.size() > 260 && (maxRun >= 16 || leadingWs >= 16 || hasCtrlWs));
      QStringList reasons;
      if (maxRun >= 16)
        reasons << QStringLiteral("%1 consecutive whitespace characters").arg(maxRun);
      if (leadingWs >= 8)
        reasons << QStringLiteral("%1 leading whitespace characters").arg(leadingWs);
      if (hasCtrlWs)
        reasons << QStringLiteral("embedded control whitespace (CR/LF/VT/FF)");
      if (args.size() > 260)
        reasons << QStringLiteral("total argument length %1 (> 260 chars)").arg(args.size());
      addFinding(
          critical ? RiskLevel::Critical : RiskLevel::High,
          QStringLiteral("ARG-PADDING"),
          QStringLiteral("Whitespace Argument Padding (CVE-2025-9491)"),
          QStringLiteral("Arguments contain UI-hiding whitespace padding (%1), "
                         "which can conceal malicious payloads past the Windows "
                         "Properties Target field limit.")
              .arg(reasons.join(QStringLiteral("; "))),
          critical ? 75 : 50);
    }
  }

  // 2. LOLBIN-EXEC
  QString matchedLolBin = matchLolBin(target);
  if (matchedLolBin.isEmpty() && !report.sources.envTarget.isEmpty())
    matchedLolBin = matchLolBin(report.sources.envTarget);
  if (!matchedLolBin.isEmpty()) {
    const bool withArgs = !trimmedArgs.isEmpty();
    addFinding(
        withArgs ? RiskLevel::High : RiskLevel::Medium,
        QStringLiteral("LOLBIN-EXEC"),
        QStringLiteral("Living-off-the-Land Binary Execution"),
        withArgs
            ? QStringLiteral("Shortcut invokes LOLBin '%1' with command-line "
                             "arguments (%2 chars), commonly abused for "
                             "scripted or proxy execution.")
                  .arg(matchedLolBin)
                  .arg(trimmedArgs.size())
            : QStringLiteral("Shortcut targets LOLBin '%1' without arguments.")
                  .arg(matchedLolBin),
        withArgs ? 45 : 25);
  }

  // 3. CMD-OBFUSCATION
  if (!trimmedArgs.isEmpty()) {
    QString normalizedArgs = trimmedArgs;
    normalizedArgs.replace(QRegularExpression(QStringLiteral("\\s+")),
                           QStringLiteral(" "));
    const qsizetype caretCount = trimmedArgs.count('^');
    QString deCareted = normalizedArgs;
    if (caretCount > 0)
      deCareted.remove('^');

    auto testBoth = [&](const QRegularExpression &re) {
      return re.match(normalizedArgs).hasMatch() ||
             (caretCount > 0 && re.match(deCareted).hasMatch());
    };

    static const QRegularExpression rePsEnc(
        QStringLiteral("(?:^|[\\s;|&\"'])(?:--|[-/])(?:ec|enc|encodedcommand)(?=$|[\\s:])"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression rePsShortE(
        QStringLiteral("(?:^|[\\s;|&])[-/]e\\s+[A-Za-z0-9+/=]{20,}"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reBase64(
        QStringLiteral("frombase64string"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reIex(
        QStringLiteral("invoke-expression|\\biex\\b"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reHiddenFlag(
        QStringLiteral("(?:^|\\s)[-/](?:w|win|window|windowstyle)\\s+(?:hidden|1)\\b"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reBypassFlag(
        QStringLiteral("(?:^|\\s)[-/](?:ep|exec|executionpolicy)\\s+(?:bypass|unrestricted)\\b"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reNopFlag(
        QStringLiteral("(?:^|\\s)[-/](?:nop|noprofile)\\b"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reDownload(
        QStringLiteral("downloadstring|downloadfile|downloaddata|"
                       "invoke-webrequest|\\biwr\\b|invoke-restmethod|"
                       "start-bitstransfer|urlcache|https?://"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reCaretPair(
        QStringLiteral("[A-Za-z]\\^[A-Za-z]"));
    static const QRegularExpression reCmdChain(
        QStringLiteral("(?:cmd(?:\\.exe)?|%comspec%)\\s+/[ckr]\\b"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reSlashC(
        QStringLiteral("(?:^|\\s)/[ckr](?:\\s|$)"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression reCmdPayload(
        QStringLiteral("&&|\\|\\||\\||>|\\^|powershell|pwsh|mshta|wscript|"
                       "cscript|certutil|bitsadmin|curl|rundll32|regsvr32|"
                       "start\\s+/(?:b|min)|https?://|\\bfor\\s+/|\\becho\\s+"),
        QRegularExpression::CaseInsensitiveOption);

    const bool isPowerShell =
        matchedLolBin == QStringLiteral("powershell.exe") ||
        matchedLolBin == QStringLiteral("pwsh.exe");
    const bool isCmd = matchedLolBin == QStringLiteral("cmd.exe");

    QStringList indicators;
    if (testBoth(rePsEnc) || testBoth(reBase64) ||
        (isPowerShell && testBoth(rePsShortE))) {
      indicators << QStringLiteral("encoded/Base64 PowerShell command");
    }
    if (testBoth(reIex)) {
      indicators << QStringLiteral("dynamic execution (Invoke-Expression/IEX)");
    }
    if (testBoth(reHiddenFlag) || testBoth(reBypassFlag) ||
        testBoth(reNopFlag)) {
      QStringList psFlags;
      if (testBoth(reHiddenFlag))
        psFlags << QStringLiteral("WindowStyle Hidden");
      if (testBoth(reBypassFlag))
        psFlags << QStringLiteral("ExecutionPolicy Bypass");
      if (testBoth(reNopFlag))
        psFlags << QStringLiteral("NoProfile");
      indicators << QStringLiteral("stealth/bypass PowerShell flags (%1)")
                        .arg(psFlags.join(QStringLiteral(", ")));
    }
    if (testBoth(reDownload)) {
      indicators << QStringLiteral("download cradle or remote URL");
    }
    if (caretCount >= 4 ||
        (reCaretPair.globalMatch(trimmedArgs).hasNext() && caretCount >= 2)) {
      indicators << QStringLiteral("batch caret obfuscation (%1 '^' chars)")
                        .arg(caretCount);
    }
    if (testBoth(reCmdChain) ||
        (isCmd && testBoth(reSlashC) && testBoth(reCmdPayload))) {
      indicators << QStringLiteral("chained/hidden cmd /c execution");
    }

    if (!indicators.isEmpty()) {
      const bool critical = indicators.size() >= 2;
      addFinding(
          critical ? RiskLevel::Critical : RiskLevel::High,
          QStringLiteral("CMD-OBFUSCATION"),
          QStringLiteral("Suspicious Command Obfuscation or Payload Delivery"),
          QStringLiteral("Arguments match high-risk execution patterns: %1.")
              .arg(indicators.join(QStringLiteral("; "))),
          critical ? 80 : 50);
    }
  }

  // 4. NTLM-ICON-LEAK
  const QString remoteIcon =
      isRemoteIconOrUri(report.link.icon)        ? report.link.icon.trimmed()
      : isRemoteIconOrUri(report.sources.envIcon) ? report.sources.envIcon.trimmed()
                                                  : QString();
  if (!remoteIcon.isEmpty()) {
    addFinding(
        RiskLevel::High, QStringLiteral("NTLM-ICON-LEAK"),
        QStringLiteral("Remote Icon Location (NTLM Credential Leak)"),
        QStringLiteral("Icon path '%1' points to a remote UNC/HTTP/file URI. "
                       "Simply browsing the folder in Windows Explorer triggers "
                       "automatic outbound SMB/WebDAV NTLM authentication.")
            .arg(remoteIcon),
        55);
  }

  // 5. UNC-TARGET
  const QString uncTarget =
      isUncPath(target)                        ? target.trimmed()
      : isUncPath(report.sources.envTarget)    ? report.sources.envTarget.trimmed()
      : isUncPath(report.sources.linkInfo)     ? report.sources.linkInfo.trimmed()
                                               : QString();
  if (!uncTarget.isEmpty()) {
    addFinding(
        RiskLevel::Medium, QStringLiteral("UNC-TARGET"),
        QStringLiteral("Remote UNC Share Target"),
        QStringLiteral("Shortcut target '%1' references a remote SMB/WebDAV "
                       "UNC share, enabling remote execution and outbound NTLM "
                       "authentication.")
            .arg(uncTarget),
        30);
  }

  // 6. ICON-MASQUERADE
  const bool execTarget =
      isExecutableOrScriptTarget(target) ||
      (!report.sources.envTarget.isEmpty() &&
       isExecutableOrScriptTarget(report.sources.envTarget));
  if (execTarget) {
    QStringList masqReasons;
    const QString &iconPrimary =
        !report.link.icon.isEmpty() ? report.link.icon : report.sources.envIcon;
    if (isDeceptiveIcon(iconPrimary)) {
      masqReasons << QStringLiteral("uses deceptive document/system icon '%1'")
                         .arg(iconPrimary.trimmed());
    }
    const QString decoyExt = doubleExtensionDecoy(fileName);
    if (!decoyExt.isEmpty()) {
      masqReasons << QStringLiteral("shortcut filename '%1' uses deceptive "
                                    "double extension '%2.lnk'")
                         .arg(extractBaseName(fileName), decoyExt);
    }
    if (!masqReasons.isEmpty()) {
      addFinding(
          RiskLevel::High, QStringLiteral("ICON-MASQUERADE"),
          QStringLiteral("Executable Masquerading as Document or Folder"),
          QStringLiteral("Shortcut points to executable/script target '%1' and %2.")
              .arg(target.isEmpty() ? report.sources.envTarget : target,
                   masqReasons.join(QStringLiteral(" and "))),
          50);
    }
  }

  // 7. HIDDEN-WINDOW
  if (report.link.show == 7 &&
      (!matchedLolBin.isEmpty() || !trimmedArgs.isEmpty())) {
    addFinding(
        RiskLevel::Medium, QStringLiteral("HIDDEN-WINDOW"),
        QStringLiteral("Minimized/Hidden Window Execution"),
        QStringLiteral("Shortcut launches with ShowCommand=7 (Minimized) while "
                       "executing %1, a common stealth technique.")
            .arg(!matchedLolBin.isEmpty()
                     ? QStringLiteral("LOLBin '%1'").arg(matchedLolBin)
                     : QStringLiteral("command-line arguments")),
        25);
  }

  // 8. TARGET-MISMATCH
  {
    QList<QPair<QString, QString>> mainSources;
    if (!report.sources.linkInfo.trimmed().isEmpty())
      mainSources.append({QStringLiteral("LinkInfo"), report.sources.linkInfo});
    if (!report.sources.idList.trimmed().isEmpty())
      mainSources.append({QStringLiteral("IDList"), report.sources.idList});
    if (!report.sources.envTarget.trimmed().isEmpty())
      mainSources.append({QStringLiteral("EnvTarget"), report.sources.envTarget});

    bool mismatch = false;
    for (qsizetype i = 0; i < mainSources.size() && !mismatch; ++i) {
      for (qsizetype j = i + 1; j < mainSources.size(); ++j) {
        if (pathsConflict(mainSources[i].second, mainSources[j].second)) {
          mismatch = true;
          break;
        }
      }
    }

    QString relClean = report.sources.relativePath.trimmed();
    if (!mismatch && !mainSources.isEmpty() && !relClean.isEmpty()) {
      const QString relBase = extractBaseName(relClean).toLower();
      if (!relBase.isEmpty() && relBase != QStringLiteral(".") &&
          relBase != QStringLiteral("..")) {
        bool matchesAny = false;
        for (const auto &src : mainSources) {
          if (extractBaseName(src.second).toLower() == relBase) {
            matchesAny = true;
            break;
          }
        }
        if (!matchesAny)
          mismatch = true;
      }
    }

    if (mismatch) {
      QStringList parts;
      for (const auto &src : mainSources)
        parts << QStringLiteral("%1='%2'").arg(src.first, src.second);
      if (!relClean.isEmpty())
        parts << QStringLiteral("RelativePath='%1'").arg(relClean);
      addFinding(
          RiskLevel::Medium, QStringLiteral("TARGET-MISMATCH"),
          QStringLiteral("Conflicting Internal Target Paths"),
          QStringLiteral("Embedded target sources disagree on target filename "
                         "or location (%1), which may indicate parser evasion "
                         "or manual tampering.")
              .arg(parts.join(QStringLiteral(", "))),
          35);
    }
  }

  // 9. TRAILING-OVERLAY
  if (report.trailingSize > 0) {
    QString magic = report.overlayMagic.trimmed();
    if (magic.isEmpty() && !rawBytes.isEmpty() && report.trailingOffset >= 0 &&
        report.trailingOffset < rawBytes.size()) {
      const qsizetype avail = rawBytes.size() - report.trailingOffset;
      const qsizetype len = std::min(avail, report.trailingSize);
      magic = fallbackOverlayMagic(rawBytes.sliced(report.trailingOffset, len));
    }
    const bool highRisk =
        report.trailingSize >= 64 || isDangerousOverlayMagic(magic);
    QString detail =
        QStringLiteral("Shortcut contains %1 trailing bytes after the Shell "
                       "Link terminal block.")
            .arg(report.trailingSize);
    if (!magic.isEmpty())
      detail += QStringLiteral(" Detected overlay signature: %1.").arg(magic);
    if (!report.overlaySha256.isEmpty())
      detail += QStringLiteral(" Overlay SHA-256: %1.").arg(report.overlaySha256);

    addFinding(highRisk ? RiskLevel::High : RiskLevel::Medium,
               QStringLiteral("TRAILING-OVERLAY"),
               QStringLiteral("Appended Trailing Overlay Payload"), detail,
               highRisk ? 55 : 25);
  }

  // 10. RUN-AS-ADMIN
  if (report.link.runAsAdmin || (report.flags & 0x00002000u) != 0) {
    addFinding(
        RiskLevel::Low, QStringLiteral("RUN-AS-ADMIN"),
        QStringLiteral("Requests Administrative Elevation (RunAsUser)"),
        QStringLiteral("The RunAsUser LinkFlag (0x2000) is set, causing "
                       "Windows to prompt for UAC elevation on launch."),
        10);
  }

  // 11. TRACKER-METADATA (Privacy notice; zero threat score so clean shortcuts stay Clean)
  if (report.tracker.valid && !report.tracker.macAddress.isEmpty()) {
    QStringList meta;
    if (!report.tracker.machineId.isEmpty())
      meta << QStringLiteral("Machine ID '%1'").arg(report.tracker.machineId);
    meta << QStringLiteral("MAC %1").arg(report.tracker.macAddress);
    if (!report.tracker.birthMacAddress.isEmpty() &&
        report.tracker.birthMacAddress != report.tracker.macAddress) {
      meta << QStringLiteral("Birth MAC %1").arg(report.tracker.birthMacAddress);
    }
    addFinding(
        RiskLevel::Low, QStringLiteral("TRACKER-METADATA"),
        QStringLiteral("Creator Machine & MAC Metadata Present"),
        QStringLiteral("TrackerDataBlock embeds creator forensics metadata "
                       "(%1). Informational privacy note; common in standard "
                       "Windows-created shortcuts.")
            .arg(meta.join(QStringLiteral(", "))),
        0);
  }

  std::stable_sort(result.findings.begin(), result.findings.end(),
                   [](const Finding &a, const Finding &b) {
                     return static_cast<int>(a.severity) >
                            static_cast<int>(b.severity);
                   });

  result.score = std::clamp(totalScore, 0, 100);
  const RiskLevel scoreLevel = levelFromScore(result.score);
  result.level = static_cast<int>(scoreLevel) >=
                         static_cast<int>(maxScoredSeverity)
                     ? scoreLevel
                     : maxScoredSeverity;
  return result;
}

} // namespace lnk
