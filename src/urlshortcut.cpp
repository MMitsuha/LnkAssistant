#include "urlshortcut.h"
#include <QCryptographicHash>
#include <QMap>
#include <QSet>
#include <QStringDecoder>
#include <algorithm>

namespace lnk {
namespace {

constexpr qsizetype kMaxUrlFileSize = 4 * 1024 * 1024;

QString sha256HexBytes(QByteArrayView data) {
  QCryptographicHash hash(QCryptographicHash::Sha256);
  hash.addData(data);
  return QString::fromLatin1(hash.result().toHex());
}

QString formatUrlHotKey(quint16 code) {
  if (!code)
    return QStringLiteral("None");
  QStringList keys;
  if (code & 0x200)
    keys << QStringLiteral("Ctrl");
  if (code & 0x400)
    keys << QStringLiteral("Alt");
  if (code & 0x100)
    keys << QStringLiteral("Shift");
  const quint16 key = code & 0xFF;
  if ((key >= 48 && key <= 57) || (key >= 65 && key <= 90))
    keys << QString(QChar(key));
  else if (key >= 112 && key <= 135)
    keys << QStringLiteral("F") + QString::number(key - 111);
  else if (key == 144)
    keys << QStringLiteral("Num Lock");
  else if (key == 145)
    keys << QStringLiteral("Scroll Lock");
  else
    keys << QStringLiteral("0x") +
                QString::number(key, 16).rightJustified(2, '0');
  return keys.join(QStringLiteral(" + "));
}

bool containsLineBreakOrNull(const QString &text) {
  for (QChar ch : text) {
    if (ch == '\r' || ch == '\n' || ch == QChar::Null)
      return true;
  }
  return false;
}

QString extractBaseName(const QString &path) {
  QString s = path.trimmed();
  s.replace('/', '\\');
  while (s.endsWith('\\'))
    s.chop(1);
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

QString decodeIniText(QByteArrayView data) {
  if (data.size() >= 3 &&
      static_cast<unsigned char>(data[0]) == 0xEF &&
      static_cast<unsigned char>(data[1]) == 0xBB &&
      static_cast<unsigned char>(data[2]) == 0xBF) {
    data = data.sliced(3);
  } else if (data.size() >= 2 &&
             static_cast<unsigned char>(data[0]) == 0xFF &&
             static_cast<unsigned char>(data[1]) == 0xFE) {
    QStringDecoder dec(QStringDecoder::Utf16LE);
    return dec.decode(data.sliced(2));
  }

  for (char c : data) {
    if (c == '\0')
      throw std::invalid_argument("Invalid .url shortcut: binary NUL byte encountered.");
  }

  QStringDecoder utf8(QStringDecoder::Utf8);
  QString decoded = utf8.decode(data);
  if (utf8.hasError())
    return QString::fromLatin1(data.data(), data.size());
  return decoded;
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

bool isUrlFile(const QString &path) {
  return path.endsWith(QStringLiteral(".url"), Qt::CaseInsensitive);
}

UrlShortcut parseUrl(QByteArrayView data) {
  if (data.isEmpty())
    throw std::invalid_argument("Empty .url shortcut.");
  if (data.size() > kMaxUrlFileSize)
    throw std::invalid_argument("Internet shortcut exceeds 4 MiB limit.");

  UrlShortcut result;
  result.fileSize = data.size();
  result.fileSha256 = sha256HexBytes(data);

  const QString text = decodeIniText(data);
  const QStringList lines = text.split('\n');

  QString currentSection;
  bool hasInternetShortcutSection = false;
  bool hasUrl = false;

  for (QString rawLine : lines) {
    if (rawLine.endsWith('\r'))
      rawLine.chop(1);
    const QString trimmed = rawLine.trimmed();
    if (trimmed.isEmpty() || trimmed.startsWith(';') || trimmed.startsWith('#'))
      continue;

    if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.size() >= 2) {
      currentSection = trimmed.mid(1, trimmed.size() - 2).trimmed();
      if (currentSection.compare(QStringLiteral("InternetShortcut"),
                                 Qt::CaseInsensitive) == 0) {
        hasInternetShortcutSection = true;
      }
      continue;
    }

    const qsizetype eq = rawLine.indexOf('=');
    if (eq <= 0)
      continue;

    const QString key = rawLine.left(eq).trimmed();
    const QString value = rawLine.mid(eq + 1).trimmed();
    if (key.isEmpty())
      continue;

    if (currentSection.compare(QStringLiteral("InternetShortcut"),
                               Qt::CaseInsensitive) == 0) {
      if (key.compare(QStringLiteral("URL"), Qt::CaseInsensitive) == 0) {
        result.url = value;
        hasUrl = !value.isEmpty();
      } else if (key.compare(QStringLiteral("IconFile"), Qt::CaseInsensitive) == 0) {
        result.iconFile = value;
      } else if (key.compare(QStringLiteral("IconIndex"), Qt::CaseInsensitive) == 0) {
        bool ok = false;
        const qint32 parsed = value.toInt(&ok, 0);
        if (ok)
          result.iconIndex = parsed;
      } else if (key.compare(QStringLiteral("WorkingDirectory"),
                             Qt::CaseInsensitive) == 0) {
        result.workingDir = value;
      } else if (key.compare(QStringLiteral("HotKey"), Qt::CaseInsensitive) == 0) {
        bool ok = false;
        const uint parsed = value.toUInt(&ok, 0);
        if (ok && parsed <= 0xFFFFu)
          result.hotKey = static_cast<quint16>(parsed);
      } else if (key.compare(QStringLiteral("Modified"), Qt::CaseInsensitive) == 0) {
        result.modified = value;
      } else {
        result.extraFields.insert(key, value);
      }
    } else if (!currentSection.isEmpty()) {
      result.extraFields.insert(
          QStringLiteral("[%1] %2").arg(currentSection, key), value);
    }
  }

  if (!hasInternetShortcutSection || !hasUrl) {
    throw std::invalid_argument(
        "Invalid .url shortcut: missing [InternetShortcut] section or URL key.");
  }
  return result;
}

QByteArray generateUrl(const UrlShortcut &shortcut) {
  const QString url = shortcut.url.trimmed();
  if (url.isEmpty())
    throw std::invalid_argument("Internet shortcut URL cannot be empty.");
  if (containsLineBreakOrNull(url) ||
      containsLineBreakOrNull(shortcut.iconFile) ||
      containsLineBreakOrNull(shortcut.workingDir) ||
      containsLineBreakOrNull(shortcut.modified)) {
    throw std::invalid_argument(
        "Internet shortcut fields must not contain CR, LF, or NUL characters.");
  }

  QString out;
  out += QStringLiteral("[InternetShortcut]\r\n");
  out += QStringLiteral("URL=") + url + QStringLiteral("\r\n");
  if (!shortcut.workingDir.isEmpty()) {
    out += QStringLiteral("WorkingDirectory=") + shortcut.workingDir +
           QStringLiteral("\r\n");
  }
  if (!shortcut.iconFile.isEmpty()) {
    out += QStringLiteral("IconFile=") + shortcut.iconFile +
           QStringLiteral("\r\n");
  }
  if (!shortcut.iconFile.isEmpty() || shortcut.iconIndex != 0) {
    out += QStringLiteral("IconIndex=") + QString::number(shortcut.iconIndex) +
           QStringLiteral("\r\n");
  }
  if (shortcut.hotKey != 0) {
    out += QStringLiteral("HotKey=") + QString::number(shortcut.hotKey) +
           QStringLiteral("\r\n");
  }
  if (!shortcut.modified.isEmpty()) {
    out += QStringLiteral("Modified=") + shortcut.modified +
           QStringLiteral("\r\n");
  }

  QMap<QString, QList<QPair<QString, QString>>> otherSections;
  for (auto it = shortcut.extraFields.cbegin();
       it != shortcut.extraFields.cend(); ++it) {
    const QString &k = it.key();
    const QString &v = it.value();
    if (containsLineBreakOrNull(k) || containsLineBreakOrNull(v)) {
      throw std::invalid_argument(
          "Internet shortcut extra fields must not contain CR, LF, or NUL.");
    }
    if (k.startsWith('[')) {
      const qsizetype close = k.indexOf(']');
      if (close > 1) {
        const QString sec = k.mid(1, close - 1).trimmed();
        const QString subKey = k.mid(close + 1).trimmed();
        if (!sec.isEmpty() && !subKey.isEmpty()) {
          otherSections[sec].append({subKey, v});
          continue;
        }
      }
    }
    if (!k.trimmed().isEmpty())
      out += k.trimmed() + QStringLiteral("=") + v + QStringLiteral("\r\n");
  }

  for (auto it = otherSections.cbegin(); it != otherSections.cend(); ++it) {
    out += QStringLiteral("\r\n[") + it.key() + QStringLiteral("]\r\n");
    for (const auto &[subKey, val] : it.value())
      out += subKey + QStringLiteral("=") + val + QStringLiteral("\r\n");
  }

  return out.toUtf8();
}

Report urlToReport(const UrlShortcut &shortcut) {
  Report report;
  report.link.target = shortcut.url;
  report.link.icon = shortcut.iconFile;
  report.link.iconIndex = shortcut.iconIndex;
  report.link.workingDir = shortcut.workingDir;
  report.link.hotKey = shortcut.hotKey;
  report.fileSha256 = shortcut.fileSha256;
  report.fileSize = shortcut.fileSize;

  Section mainSection{QStringLiteral("Internet Shortcut"), {}, {}, {}};
  mainSection.add(QStringLiteral("URL"), shortcut.url);
  mainSection.add(QStringLiteral("Working directory"), shortcut.workingDir);
  mainSection.add(QStringLiteral("Icon file"), shortcut.iconFile);
  mainSection.add(QStringLiteral("Icon index"),
                  QString::number(shortcut.iconIndex));
  mainSection.add(QStringLiteral("Hotkey"), formatUrlHotKey(shortcut.hotKey));
  mainSection.add(QStringLiteral("Modified"), shortcut.modified);
  report.sections.append(std::move(mainSection));

  if (!shortcut.extraFields.isEmpty()) {
    Section extraSection{QStringLiteral("Extra fields"), {}, {}, {}};
    for (auto it = shortcut.extraFields.cbegin();
         it != shortcut.extraFields.cend(); ++it) {
      extraSection.add(it.key(), it.value());
    }
    report.sections.append(std::move(extraSection));
  }

  return report;
}

AuditReport auditUrl(const UrlShortcut &shortcut, const QString &fileName) {
  AuditReport result;
  int totalScore = 0;
  RiskLevel maxSeverity = RiskLevel::Clean;

  auto addFinding = [&](RiskLevel severity, QString ruleId, QString title,
                        QString detail, int weight) {
    result.findings.append(
        Finding{severity, std::move(ruleId), std::move(title), std::move(detail)});
    if (weight > 0) {
      totalScore += weight;
      if (static_cast<int>(severity) > static_cast<int>(maxSeverity))
        maxSeverity = severity;
    }
  };

  const QString urlTrimmed = shortcut.url.trimmed();
  const QString urlLower = urlTrimmed.toLower();

  // 1. Dangerous URL schemes / local or UNC targets
  if (urlLower.startsWith(QStringLiteral("ms-msdt:"))) {
    addFinding(
        RiskLevel::Critical, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("Dangerous ms-msdt: Protocol Handler"),
        QStringLiteral("URL uses the 'ms-msdt:' protocol handler (Follina / "
                       "CVE-2022-30190 vector) which can execute arbitrary "
                       "commands."),
        85);
  } else if (urlLower.startsWith(QStringLiteral("search-ms:"))) {
    addFinding(
        RiskLevel::Critical, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("Dangerous search-ms: Protocol Handler"),
        QStringLiteral("URL uses the 'search-ms:' protocol handler, commonly "
                       "abused to present attacker-controlled SMB/WebDAV "
                       "shares inside Windows Explorer."),
        80);
  } else if (urlLower.startsWith(QStringLiteral("ms-officecmd:"))) {
    addFinding(
        RiskLevel::Critical, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("Dangerous ms-officecmd: Protocol Handler"),
        QStringLiteral("URL invokes the 'ms-officecmd:' handler, which can "
                       "trigger unintended Office command execution."),
        80);
  } else if (urlLower.startsWith(QStringLiteral("javascript:")) ||
             urlLower.startsWith(QStringLiteral("vbscript:"))) {
    addFinding(
        RiskLevel::High, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("Script URI Scheme in Internet Shortcut"),
        QStringLiteral("URL uses an inline script scheme ('%1'), which can "
                       "execute script code in legacy handlers.")
            .arg(urlLower.section(':', 0, 0) + QStringLiteral(":")),
        60);
  } else if (urlLower.startsWith(QStringLiteral("mhtml:")) ||
             urlLower.startsWith(QStringLiteral("data:")) ||
             urlLower.startsWith(QStringLiteral("ms-appinstaller:"))) {
    addFinding(
        RiskLevel::High, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("High-Risk URI Scheme in Internet Shortcut"),
        QStringLiteral("URL uses the '%1' scheme, frequently abused for "
                       "embedded payloads or unauthorized package delivery.")
            .arg(urlLower.section(':', 0, 0) + QStringLiteral(":")),
        55);
  } else if (urlLower.startsWith(QStringLiteral("file:"))) {
    const bool uncFile =
        urlLower.startsWith(QStringLiteral("file:////")) ||
        urlLower.startsWith(QStringLiteral("file://\\\\")) ||
        urlLower.startsWith(QStringLiteral("file:\\\\"));
    addFinding(
        uncFile ? RiskLevel::Critical : RiskLevel::High,
        QStringLiteral("URL-DANGEROUS-SCHEME"),
        uncFile ? QStringLiteral("Remote UNC file:// Target (NTLM / RCE Risk)")
                : QStringLiteral("Local/Network file:// Target in Internet Shortcut"),
        QStringLiteral("URL target '%1' uses the 'file:' scheme, allowing "
                       "direct local or SMB/WebDAV file launch and potential "
                       "NTLM authentication leak.")
            .arg(urlTrimmed),
        uncFile ? 80 : 55);
  } else if (urlTrimmed.startsWith(QStringLiteral("\\\\")) ||
             urlTrimmed.startsWith(QStringLiteral("//"))) {
    addFinding(
        RiskLevel::High, QStringLiteral("URL-DANGEROUS-SCHEME"),
        QStringLiteral("UNC Share Target in Internet Shortcut"),
        QStringLiteral("URL target '%1' points directly to a UNC network "
                       "share, exposing NTLM credentials and enabling remote "
                       "payload execution (CVE-2024-21412 pattern).")
            .arg(urlTrimmed),
        65);
  } else if (urlLower.size() >= 3 && urlLower[0] >= 'a' && urlLower[0] <= 'z' &&
             urlLower[1] == ':' && (urlLower[2] == '\\' || urlLower[2] == '/')) {
    static const QSet<QString> execExts = {
        QStringLiteral(".exe"), QStringLiteral(".bat"), QStringLiteral(".cmd"),
        QStringLiteral(".vbs"), QStringLiteral(".js"),  QStringLiteral(".ps1"),
        QStringLiteral(".hta"), QStringLiteral(".com"), QStringLiteral(".scr"),
        QStringLiteral(".msi"),
    };
    const bool isExec = execExts.contains(extractExtensionLower(urlTrimmed));
    addFinding(
        isExec ? RiskLevel::High : RiskLevel::Medium,
        QStringLiteral("URL-LOCAL-PATH"),
        QStringLiteral("Local Filesystem Target in Internet Shortcut"),
        QStringLiteral("URL target '%1' points to a local Windows path rather "
                       "than an HTTP(S) web resource.")
            .arg(urlTrimmed),
        isExec ? 55 : 25);
  }

  // 2. Remote IconFile NTLM leak (CVE-2024-21412 / SMB & WebDAV icon leak)
  const QString iconTrimmed = shortcut.iconFile.trimmed();
  const QString iconLower = iconTrimmed.toLower();
  if (!iconTrimmed.isEmpty() &&
      (iconTrimmed.startsWith(QStringLiteral("\\\\")) ||
       iconTrimmed.startsWith(QStringLiteral("//")) ||
       iconLower.startsWith(QStringLiteral("http://")) ||
       iconLower.startsWith(QStringLiteral("https://")) ||
       iconLower.startsWith(QStringLiteral("file://")))) {
    addFinding(
        RiskLevel::High, QStringLiteral("URL-NTLM-ICON"),
        QStringLiteral("Remote IconFile (NTLM Credential Leak)"),
        QStringLiteral("IconFile '%1' references a remote UNC/HTTP/file "
                       "resource. Viewing the folder in Windows Explorer "
                       "automatically triggers outbound SMB/WebDAV NTLM "
                       "authentication without user interaction.")
            .arg(iconTrimmed),
        60);
  }

  // 3. Double extension masquerading (.pdf.url, .docx.url, etc.)
  const QString baseName = extractBaseName(fileName).toLower();
  if (baseName.endsWith(QStringLiteral(".url"))) {
    const QString inner = baseName.left(baseName.size() - 4);
    const QString ext = extractExtensionLower(inner);
    static const QSet<QString> decoyExts = {
        QStringLiteral(".pdf"),  QStringLiteral(".doc"),  QStringLiteral(".docx"),
        QStringLiteral(".xls"),  QStringLiteral(".xlsx"), QStringLiteral(".ppt"),
        QStringLiteral(".pptx"), QStringLiteral(".rtf"),  QStringLiteral(".txt"),
        QStringLiteral(".csv"),  QStringLiteral(".jpg"),  QStringLiteral(".jpeg"),
        QStringLiteral(".png"),  QStringLiteral(".gif"),  QStringLiteral(".bmp"),
        QStringLiteral(".zip"),  QStringLiteral(".rar"),  QStringLiteral(".7z"),
        QStringLiteral(".mp3"),  QStringLiteral(".mp4"),
    };
    if (decoyExts.contains(ext)) {
      addFinding(
          RiskLevel::High, QStringLiteral("URL-DOUBLE-EXT"),
          QStringLiteral("Deceptive Double Extension (.url Masquerading)"),
          QStringLiteral("Internet shortcut filename '%1' uses deceptive "
                         "double extension '%2.url', which Windows Explorer "
                         "hides by default to imitate a benign document.")
              .arg(extractBaseName(fileName), ext),
          50);
    }
  }

  // 4. Remote UNC WorkingDirectory
  const QString wdTrimmed = shortcut.workingDir.trimmed();
  if (wdTrimmed.startsWith(QStringLiteral("\\\\")) ||
      wdTrimmed.startsWith(QStringLiteral("//"))) {
    addFinding(
        RiskLevel::Medium, QStringLiteral("URL-UNC-WORKDIR"),
        QStringLiteral("Remote UNC Working Directory"),
        QStringLiteral("WorkingDirectory '%1' points to a remote UNC share.")
            .arg(wdTrimmed),
        30);
  }

  std::stable_sort(result.findings.begin(), result.findings.end(),
                   [](const Finding &a, const Finding &b) {
                     return static_cast<int>(a.severity) >
                            static_cast<int>(b.severity);
                   });

  result.score = std::clamp(totalScore, 0, 100);
  const RiskLevel scoreLevel = levelFromScore(result.score);
  result.level = static_cast<int>(scoreLevel) >= static_cast<int>(maxSeverity)
                     ? scoreLevel
                     : maxSeverity;
  return result;
}

} // namespace lnk
