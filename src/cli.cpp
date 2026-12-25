#include "batch.h"
#include "diff.h"
#include "export.h"
#include "forensics.h"
#include "icons.h"
#include "jumplist.h"
#include "lnk.h"
#include "security.h"
#include "urlshortcut.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QStringList>
#include <algorithm>
#include <cstdio>
#include <exception>
#include <limits>
#include <stdexcept>
#include <utility>

namespace {

constexpr auto kVersion = "2.0.0";

void writeStdoutBytes(QByteArrayView data) {
  if (!data.isEmpty())
    std::fwrite(data.data(), 1, static_cast<size_t>(data.size()), stdout);
}

void writeStdout(const QString &text) {
  const QByteArray utf8 = text.toUtf8();
  writeStdoutBytes(utf8);
}

void writeStdoutLine(const QString &text = {}) {
  writeStdout(text);
  std::fputc('\n', stdout);
}

void writeStdoutPayload(QByteArrayView bytes) {
  writeStdoutBytes(bytes);
  if (bytes.isEmpty() || bytes.at(bytes.size() - 1) != '\n')
    std::fputc('\n', stdout);
}

void writeStderrLine(const QString &text) {
  const QByteArray utf8 = text.toUtf8();
  if (!utf8.isEmpty())
    std::fwrite(utf8.constData(), 1, static_cast<size_t>(utf8.size()), stderr);
  std::fputc('\n', stderr);
}

bool matchOption(const QStringList &args, int &index, const QString &flag,
                 QString &value, QString &error) {
  const QString &arg = args[index];
  if (arg == flag) {
    if (index + 1 >= args.size()) {
      error = QStringLiteral("Missing value for option %1.").arg(flag);
      return true;
    }
    value = args[++index];
    return true;
  }
  const QString prefix = flag + QLatin1Char('=');
  if (arg.startsWith(prefix)) {
    value = arg.mid(prefix.size());
    return true;
  }
  return false;
}

bool parseIntStrict(const QString &text, qint32 &out) {
  bool ok = false;
  const qint64 parsed = text.trimmed().toLongLong(&ok, 10);
  if (!ok || parsed < std::numeric_limits<qint32>::min() ||
      parsed > std::numeric_limits<qint32>::max()) {
    return false;
  }
  out = static_cast<qint32>(parsed);
  return true;
}

bool parseCodePage(const QString &text, int &out, QString &error) {
  qint32 val = 0;
  if (!parseIntStrict(text, val) || val <= 0) {
    error = QStringLiteral("Invalid code page: %1").arg(text);
    return false;
  }
  out = val;
  return true;
}

bool parseMaxMiB(const QString &text, int &out, QString &error) {
  qint32 val = 0;
  if (!parseIntStrict(text, val) || val < 1 || val > 256) {
    error = QStringLiteral("Invalid --max-mib value '%1' (expected 1..256).")
                .arg(text);
    return false;
  }
  out = val;
  return true;
}

bool parseRiskThreshold(const QString &text, lnk::RiskLevel &out,
                        QString &error) {
  const QString lower = text.trimmed().toLower();
  if (lower == QLatin1String("low")) {
    out = lnk::RiskLevel::Low;
    return true;
  }
  if (lower == QLatin1String("medium")) {
    out = lnk::RiskLevel::Medium;
    return true;
  }
  if (lower == QLatin1String("high")) {
    out = lnk::RiskLevel::High;
    return true;
  }
  if (lower == QLatin1String("critical")) {
    out = lnk::RiskLevel::Critical;
    return true;
  }
  error = QStringLiteral(
              "Invalid --fail-on-risk level '%1' (expected low|medium|high|critical).")
              .arg(text);
  return false;
}

bool readFileBytes(const QString &path, int maxMiB, QByteArray &out,
                   QString &error) {
  if (maxMiB < 1 || maxMiB > 256) {
    error = QStringLiteral("Invalid read limit: %1 MiB.").arg(maxMiB);
    return false;
  }
  QFileInfo fi(path);
  if (!fi.exists()) {
    error = QStringLiteral("File not found: %1").arg(path);
    return false;
  }
  if (fi.isDir()) {
    error = QStringLiteral("Path is a directory, not a file: %1").arg(path);
    return false;
  }
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    error = QStringLiteral("Cannot open %1: %2").arg(path, file.errorString());
    return false;
  }
  const qint64 limit = qint64(maxMiB) * 1024LL * 1024LL;
  if (file.size() > limit) {
    error = QStringLiteral("File exceeds the selected read limit (%1 MiB): %2")
                .arg(maxMiB)
                .arg(path);
    return false;
  }
  out = file.read(limit + 1);
  if (file.error() != QFileDevice::NoError) {
    error = QStringLiteral("Cannot read %1: %2").arg(path, file.errorString());
    return false;
  }
  if (out.size() > limit) {
    error = QStringLiteral("File exceeds the selected read limit (%1 MiB): %2")
                .arg(maxMiB)
                .arg(path);
    return false;
  }
  return true;
}

bool writeFileAtomic(const QString &path, QByteArrayView bytes, QString &error) {
  QFileInfo fi(path);
  const QString parentDir = fi.dir().path();
  if (!parentDir.isEmpty() && !fi.dir().exists() && !QDir().mkpath(parentDir)) {
    error = QStringLiteral("Cannot create parent directory for %1.").arg(path);
    return false;
  }
  QSaveFile file(path);
  if (!file.open(QIODevice::WriteOnly)) {
    error = QStringLiteral("Cannot open %1 for writing: %2")
                .arg(path, file.errorString());
    return false;
  }
  if (!bytes.isEmpty() &&
      file.write(bytes.data(), bytes.size()) != bytes.size()) {
    error = QStringLiteral("Cannot write %1: %2").arg(path, file.errorString());
    return false;
  }
  if (!file.commit()) {
    error = QStringLiteral("Cannot commit %1: %2").arg(path, file.errorString());
    return false;
  }
  return true;
}

QString sanitizeFileComponent(const QString &raw) {
  QString out;
  out.reserve(raw.size());
  for (QChar ch : raw) {
    if (ch.isLetterOrNumber() || ch == QLatin1Char('_') ||
        ch == QLatin1Char('-') || ch == QLatin1Char('.')) {
      out.append(ch);
    } else {
      out.append(QLatin1Char('_'));
    }
  }
  while (out.startsWith(QLatin1Char('.')))
    out.remove(0, 1);
  out.replace(QStringLiteral(".."), QStringLiteral("_"));
  if (out.isEmpty())
    out = QStringLiteral("entry");
  return out;
}

QString escapeMarkdownCell(QString value) {
  value.replace(QLatin1Char('|'), QStringLiteral("\\|"));
  value.replace(QLatin1Char('\r'), QString());
  value.replace(QLatin1Char('\n'), QStringLiteral("<br>"));
  return value;
}

QString formatReportText(const QString &filePath, const lnk::Report &report,
                         const lnk::AuditReport &aud) {
  QStringList lines;
  lines << QStringLiteral("File:      %1").arg(filePath);
  if (report.fileSize > 0)
    lines << QStringLiteral("Size:      %1 bytes").arg(report.fileSize);
  if (!report.fileSha256.isEmpty())
    lines << QStringLiteral("SHA-256:   %1").arg(report.fileSha256);
  lines << QStringLiteral("Target:    %1")
               .arg(report.link.target.isEmpty() ? QStringLiteral("Unresolved")
                                                 : report.link.target);
  const QString cmd = lnk::effectiveCommand(report.link);
  if (!cmd.isEmpty())
    lines << QStringLiteral("Command:   %1").arg(cmd);
  lines << QStringLiteral("Risk:      %1 (score %2)")
               .arg(lnk::riskLevelName(aud.level))
               .arg(aud.score);

  if (!aud.findings.isEmpty()) {
    lines << QString();
    lines << QStringLiteral("[Security Findings]");
    for (const auto &f : aud.findings) {
      QString entry = QStringLiteral("  - [%1] %2: %3")
                          .arg(lnk::riskLevelName(f.severity), f.ruleId, f.title);
      if (!f.detail.isEmpty())
        entry += QStringLiteral(" — %1").arg(f.detail);
      lines << entry;
    }
  }

  if (report.trailingSize > 0) {
    lines << QString();
    lines << QStringLiteral("[Overlay]");
    lines << QStringLiteral("  Offset:    %1").arg(report.trailingOffset);
    lines << QStringLiteral("  Size:      %1 bytes").arg(report.trailingSize);
    if (!report.overlayMagic.isEmpty())
      lines << QStringLiteral("  Magic:     %1").arg(report.overlayMagic);
    if (!report.overlaySha256.isEmpty())
      lines << QStringLiteral("  SHA-256:   %1").arg(report.overlaySha256);
  }

  for (const auto &section : report.sections) {
    QStringList nonEmpty;
    for (const auto &[label, value] : section.fields) {
      if (!value.isEmpty())
        nonEmpty << QStringLiteral("  %1: %2").arg(label, value);
    }
    if (!nonEmpty.isEmpty()) {
      lines << QString();
      lines << QStringLiteral("[%1]").arg(section.title);
      lines << nonEmpty;
    }
  }

  if (report.hasLegacyNonAscii && !report.legacyCandidates.isEmpty()) {
    lines << QString();
    lines << QStringLiteral("[Legacy Encoding Candidates]");
    for (const auto &cand : report.legacyCandidates) {
      lines << QStringLiteral("  - CP %1 (%2): %3")
                   .arg(cand.codePage)
                   .arg(cand.label, cand.preview);
    }
  }

  return lines.join(QLatin1Char('\n'));
}

QString formatJumpListText(const QString &filePath,
                           const lnk::JumpListReport &jl) {
  QStringList lines;
  lines << QStringLiteral("File:    %1").arg(filePath);
  if (!jl.format.isEmpty())
    lines << QStringLiteral("Format:  %1").arg(jl.format);
  if (!jl.appId.isEmpty())
    lines << QStringLiteral("AppID:   %1").arg(jl.appId);
  lines << QStringLiteral("Entries: %1").arg(jl.entries.size());

  if (!jl.warnings.isEmpty()) {
    lines << QString();
    lines << QStringLiteral("[Warnings]");
    for (const QString &w : jl.warnings)
      lines << QStringLiteral("  - %1").arg(w);
  }

  for (qsizetype i = 0; i < jl.entries.size(); ++i) {
    const auto &e = jl.entries[i];
    lines << QString();
    lines << QStringLiteral("[%1] %2")
                 .arg(i + 1)
                 .arg(e.streamName.isEmpty() ? QStringLiteral("(unnamed)")
                                             : e.streamName);
    if (!e.category.isEmpty())
      lines << QStringLiteral("  Category:    %1").arg(e.category);
    const QString target =
        !e.report.link.target.isEmpty() ? e.report.link.target : e.pathHint;
    if (!target.isEmpty())
      lines << QStringLiteral("  Target:      %1").arg(target);
    const QString cmd = lnk::effectiveCommand(e.report.link);
    if (!cmd.isEmpty() && cmd != target)
      lines << QStringLiteral("  Command:     %1").arg(cmd);
    if (!e.pathHint.isEmpty() && e.pathHint != target)
      lines << QStringLiteral("  Path hint:   %1").arg(e.pathHint);
    if (!e.hostname.isEmpty())
      lines << QStringLiteral("  Hostname:    %1").arg(e.hostname);
    if (!e.lastAccessUtc.isEmpty())
      lines << QStringLiteral("  Last access: %1").arg(e.lastAccessUtc);
    if (e.accessCount > 0)
      lines << QStringLiteral("  Accesses:    %1").arg(e.accessCount);
    if (e.pinStatus >= 0)
      lines << QStringLiteral("  Pin status:  %1").arg(e.pinStatus);
    if (!e.lnkBytes.isEmpty())
      lines << QStringLiteral("  LNK size:    %1 bytes").arg(e.lnkBytes.size());
    if (!e.error.isEmpty())
      lines << QStringLiteral("  Error:       %1").arg(e.error);
  }

  return lines.join(QLatin1Char('\n'));
}

QString formatJumpListMarkdown(const QString &filePath,
                               const lnk::JumpListReport &jl) {
  QStringList lines;
  lines << QStringLiteral("# Jump List: `%1`")
               .arg(QFileInfo(filePath).fileName());
  lines << QString();
  if (!jl.format.isEmpty())
    lines << QStringLiteral("- **Format:** %1").arg(jl.format);
  if (!jl.appId.isEmpty())
    lines << QStringLiteral("- **AppID:** `%1`").arg(jl.appId);
  lines << QStringLiteral("- **Entries:** %1").arg(jl.entries.size());

  if (!jl.warnings.isEmpty()) {
    lines << QString();
    lines << QStringLiteral("## Warnings");
    for (const QString &w : jl.warnings)
      lines << QStringLiteral("- %1").arg(w);
  }

  lines << QString();
  lines << QStringLiteral("## Entries");
  lines << QString();
  lines << QStringLiteral(
      "| # | Stream | Category | Target | Hostname | Last Access (UTC) | Accesses | Error |");
  lines << QStringLiteral("| --- | --- | --- | --- | --- | --- | ---: | --- |");
  for (qsizetype i = 0; i < jl.entries.size(); ++i) {
    const auto &e = jl.entries[i];
    const QString target =
        !e.report.link.target.isEmpty() ? e.report.link.target : e.pathHint;
    lines << QStringLiteral("| %1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 |")
                 .arg(i + 1)
                 .arg(escapeMarkdownCell(e.streamName),
                      escapeMarkdownCell(e.category),
                      escapeMarkdownCell(target),
                      escapeMarkdownCell(e.hostname),
                      escapeMarkdownCell(e.lastAccessUtc))
                 .arg(e.accessCount)
                 .arg(escapeMarkdownCell(e.error));
  }
  return lines.join(QLatin1Char('\n'));
}

QString diffKindSymbol(lnk::DiffKind kind) {
  switch (kind) {
  case lnk::DiffKind::Unchanged:
    return QStringLiteral("=");
  case lnk::DiffKind::Added:
    return QStringLiteral("+");
  case lnk::DiffKind::Removed:
    return QStringLiteral("-");
  case lnk::DiffKind::Changed:
    return QStringLiteral("~");
  }
  return QStringLiteral("?");
}

bool loadShortcutOrUrlReport(const QString &path, lnk::ParseOptions options,
                             lnk::Report &report, QString &error) {
  QByteArray data;
  if (!readFileBytes(path, options.maxMiB, data, error))
    return false;
  try {
    if (!data.startsWith(lnk::signature) && lnk::isUrlFile(path)) {
      const auto url = lnk::parseUrl(data);
      report = lnk::urlToReport(url);
    } else {
      report = lnk::parse(data, options);
    }
    return true;
  } catch (const std::invalid_argument &e) {
    error = QStringLiteral("%1: %2").arg(path, QString::fromUtf8(e.what()));
    return false;
  }
}

void printGlobalHelp(bool toStderr = false) {
  const QString text = QStringLiteral(
      "lnk-cli %1 — Cross-platform Windows shortcut (.lnk, .url) & Jump List CLI\n"
      "Targets are never executed.\n"
      "\n"
      "Usage:\n"
      "  lnk-cli <command> [options] [args...]\n"
      "  lnk-cli --help | -h | --version\n"
      "\n"
      "Commands:\n"
      "  inspect   Inspect a .lnk, .url, or Jump List file\n"
      "  audit     Security-audit shortcut files or directories\n"
      "  create    Create a Windows .lnk or Internet .url shortcut\n"
      "  sanitize  Strip forensic/tracking metadata from a .lnk file\n"
      "  diff      Compare two .lnk or .url files\n"
      "  migrate   Batch-replace path prefixes across shortcuts in a directory\n"
      "  jumplist  Inspect and optionally extract Jump List embedded .lnk entries\n"
      "  icon      List icon groups or extract an icon to PNG from ICO/EXE/DLL\n"
      "\n"
      "Run 'lnk-cli <command> --help' for details on a specific command.")
                           .arg(QString::fromLatin1(kVersion));
  if (toStderr)
    writeStderrLine(text);
  else
    writeStdoutLine(text);
}

void printInspectHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli inspect <file> [--json|--markdown] [--cp <codepage>] [--max-mib <N>] [--extract-overlay <out>]\n"
      "\n"
      "Inspect a .lnk, .url, or Jump List (.automaticDestinations-ms / .customDestinations-ms) file.\n"
      "\n"
      "Options:\n"
      "  --json                   Output report as JSON\n"
      "  --markdown               Output report as Markdown\n"
      "  --cp <codepage>          Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>            Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  --extract-overlay <out>  Write trailing overlay bytes (if present) to <out>\n"
      "  -h, --help               Show this help message"));
}

void printAuditHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli audit <path...> [--json|--csv|--markdown] [--recursive] [--cp <N>] [--max-mib <N>] [--fail-on-risk <low|medium|high|critical>]\n"
      "\n"
      "Audit one or more shortcut files or directories.\n"
      "Exit codes: 0 = clean/ok, 1 = usage or IO error, 2 = --fail-on-risk threshold met.\n"
      "\n"
      "Options:\n"
      "  --json                        Output audit results as JSON\n"
      "  --csv                         Output audit results as CSV\n"
      "  --markdown                    Output audit results as Markdown\n"
      "  -r, --recursive               Recursively scan subdirectories\n"
      "  --cp <N>                      Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>                 Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  --fail-on-risk <level>        Exit with code 2 if any item reaches low|medium|high|critical\n"
      "  -h, --help                    Show this help message"));
}

void printCreateHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli create <output> --target <path> [options]\n"
      "\n"
      "Create a Windows shortcut (.lnk) or Internet shortcut (.url when <output> ends with .url).\n"
      "\n"
      "Options:\n"
      "  --target <path>                    Target path or URL (required)\n"
      "  --args <str>                       Command-line arguments (.lnk)\n"
      "  --workdir <path>                   Working directory\n"
      "  --desc <str>                       Description (.lnk)\n"
      "  --icon <path>                      Icon file path\n"
      "  --icon-index <N>                   Icon group index or negative resource ID (default: 0)\n"
      "  --window normal|maximized|minimized Window mode (default: normal)\n"
      "  --hotkey <str>                     Hotkey (e.g. 'Ctrl+Alt+N')\n"
      "  --dir                              Mark target as a directory (.lnk)\n"
      "  --admin                            Set RunAsUser / Run as administrator (.lnk)\n"
      "  -h, --help                         Show this help message"));
}

void printSanitizeHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli sanitize <input.lnk> <output.lnk> [--cp <N>] [--max-mib <N>]\n"
      "\n"
      "Parse <input.lnk> and write a fresh sanitized .lnk stripping TrackerDataBlock,\n"
      "Machine ID, volume serial, timestamps, overlay, and extra forensic metadata.\n"
      "\n"
      "Options:\n"
      "  --cp <N>       Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>  Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  -h, --help     Show this help message"));
}

void printDiffHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli diff <left> <right> [--json|--markdown] [--only-diff] [--cp <N>] [--max-mib <N>]\n"
      "\n"
      "Compare two .lnk or .url files field by field.\n"
      "\n"
      "Options:\n"
      "  --json         Output diff as JSON\n"
      "  --markdown     Output diff as Markdown\n"
      "  --only-diff    Show only added, removed, and changed rows\n"
      "  --cp <N>       Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>  Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  -h, --help     Show this help message"));
}

void printMigrateHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli migrate <dir> --find <old> --replace <new> [--out <dir>] [--dry-run] [--case-sensitive] [--json]\n"
      "\n"
      "Scan <dir> for shortcuts and replace matching path prefixes.\n"
      "\n"
      "Options:\n"
      "  --find <old>       Prefix/text to find (required)\n"
      "  --replace <new>    Replacement text (required)\n"
      "  --out <dir>        Write migrated files under <dir> instead of modifying in place\n"
      "  --dry-run          Preview changes without writing files\n"
      "  --case-sensitive   Match --find case-sensitively (default: case-insensitive)\n"
      "  --json             Output migration report as JSON\n"
      "  --cp <N>           Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>      Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  -h, --help         Show this help message"));
}

void printJumpListHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli jumplist <file> [--json|--markdown] [--extract-dir <dir>] [--cp <N>] [--max-mib <N>]\n"
      "\n"
      "Inspect an .automaticDestinations-ms or .customDestinations-ms Jump List file.\n"
      "\n"
      "Options:\n"
      "  --json               Output Jump List report as JSON\n"
      "  --markdown           Output Jump List report as Markdown\n"
      "  --extract-dir <dir>  Extract embedded .lnk streams safely into <dir>\n"
      "  --cp <N>             Legacy ANSI Windows code page (default: 1252)\n"
      "  --max-mib <N>        Maximum file read limit in MiB, 1..256 (default: 16)\n"
      "  -h, --help           Show this help message"));
}

void printIconHelp() {
  writeStdoutLine(QStringLiteral(
      "Usage:\n"
      "  lnk-cli icon <source> [--list] [--index <N>] [--out <file.png>] [--json]\n"
      "\n"
      "List icon groups or extract an icon from an ICO, EXE, or DLL file.\n"
      "\n"
      "Options:\n"
      "  --list            List all available icon groups\n"
      "  --index <N>       Icon group index (>= 0) or negative resource ID (default: 0)\n"
      "  --out <file.png>  Save extracted icon image as PNG\n"
      "  --json            Output icon group listing as JSON\n"
      "  -h, --help        Show this help message"));
}

int cmdInspect(const QStringList &args) {
  enum class Format { Text, Json, Markdown };
  Format format = Format::Text;
  bool formatSet = false;
  lnk::ParseOptions options;
  QString extractOverlayPath;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printInspectHelp();
        return 0;
      }
      if (arg == QLatin1String("--json")) {
        if (formatSet && format != Format::Json) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Json;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--markdown") || arg == QLatin1String("--md")) {
        if (formatSet && format != Format::Markdown) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Markdown;
        formatSet = true;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--extract-overlay"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        if (val.isEmpty()) {
          writeStderrLine(
              QStringLiteral("--extract-overlay requires a non-empty output path."));
          return 1;
        }
        extractOverlayPath = val;
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 1) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli inspect <file> [options]"));
    return 1;
  }

  const QString &filePath = positional.first();
  QByteArray data;
  QString error;
  if (!readFileBytes(filePath, options.maxMiB, data, error)) {
    writeStderrLine(error);
    return 1;
  }

  const QString fileName = QFileInfo(filePath).fileName();

  try {
    if (!data.startsWith(lnk::signature) &&
        (lnk::isJumpListFile(filePath) || lnk::looksLikeJumpList(data))) {
      const auto jl = lnk::parseJumpList(data, fileName, options);
      if (!extractOverlayPath.isEmpty()) {
        writeStderrLine(
            QStringLiteral("Note: Jump Lists do not contain a single LNK overlay; nothing written."));
      }
      if (format == Format::Json)
        writeStdoutPayload(lnk::jumpListToJson(jl));
      else if (format == Format::Markdown)
        writeStdoutLine(formatJumpListMarkdown(filePath, jl));
      else
        writeStdoutLine(formatJumpListText(filePath, jl));
      return 0;
    }

    if (!data.startsWith(lnk::signature) && lnk::isUrlFile(filePath)) {
      const auto url = lnk::parseUrl(data);
      const auto report = lnk::urlToReport(url);
      const auto aud = lnk::auditUrl(url, fileName);
      if (!extractOverlayPath.isEmpty()) {
        writeStderrLine(
            QStringLiteral("Note: .url files do not contain a trailing binary overlay; nothing written."));
      }
      if (format == Format::Json)
        writeStdoutPayload(lnk::toJson(report, aud, fileName));
      else if (format == Format::Markdown)
        writeStdoutLine(lnk::toMarkdown(report, aud, fileName));
      else
        writeStdoutLine(formatReportText(filePath, report, aud));
      return 0;
    }

    const auto report = lnk::parse(data, options);
    const auto aud = lnk::audit(report, fileName, data);

    if (!extractOverlayPath.isEmpty()) {
      if (report.trailingOffset >= 0 && report.trailingSize > 0 &&
          report.trailingOffset + report.trailingSize <= data.size()) {
        const QByteArrayView overlay =
            QByteArrayView(data).sliced(report.trailingOffset,
                                        report.trailingSize);
        if (!writeFileAtomic(extractOverlayPath, overlay, error)) {
          writeStderrLine(error);
          return 1;
        }
        writeStderrLine(QStringLiteral("Extracted %1 overlay bytes to %2")
                            .arg(report.trailingSize)
                            .arg(extractOverlayPath));
      } else {
        writeStderrLine(
            QStringLiteral("No trailing overlay bytes present; nothing written."));
      }
    }

    if (format == Format::Json)
      writeStdoutPayload(lnk::toJson(report, aud, fileName));
    else if (format == Format::Markdown)
      writeStdoutLine(lnk::toMarkdown(report, aud, fileName));
    else
      writeStdoutLine(formatReportText(filePath, report, aud));
    return 0;
  } catch (const std::invalid_argument &e) {
    writeStderrLine(QString::fromUtf8(e.what()));
    return 1;
  }
}

int cmdAudit(const QStringList &args) {
  enum class Format { Text, Json, Csv, Markdown };
  Format format = Format::Text;
  bool formatSet = false;
  bool recursive = false;
  lnk::ParseOptions options;
  bool hasFailThreshold = false;
  lnk::RiskLevel failThreshold = lnk::RiskLevel::High;
  QStringList paths;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printAuditHelp();
        return 0;
      }
      if (arg == QLatin1String("--json")) {
        if (formatSet && format != Format::Json) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Json;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--csv")) {
        if (formatSet && format != Format::Csv) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Csv;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--markdown") || arg == QLatin1String("--md")) {
        if (formatSet && format != Format::Markdown) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Markdown;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--recursive") || arg == QLatin1String("-r")) {
        recursive = true;
        continue;
      }
      if (arg == QLatin1String("--no-recursive")) {
        recursive = false;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--fail-on-risk"), val, err)) {
        if (!err.isEmpty() || !parseRiskThreshold(val, failThreshold, err)) {
          writeStderrLine(err);
          return 1;
        }
        hasFailThreshold = true;
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    paths.append(arg);
  }

  if (paths.isEmpty()) {
    writeStderrLine(QStringLiteral("Usage: lnk-cli audit <path...> [options]"));
    return 1;
  }

  for (const QString &p : paths) {
    if (!QFileInfo::exists(p)) {
      writeStderrLine(QStringLiteral("Path not found: %1").arg(p));
      return 1;
    }
  }

  const auto items = lnk::scanPaths(paths, recursive, options);

  bool thresholdExceeded = false;
  int errorCount = 0;
  int counts[5] = {0, 0, 0, 0, 0};

  for (const auto &item : items) {
    if (!item.error.isEmpty()) {
      ++errorCount;
      continue;
    }
    const int lvl = static_cast<int>(item.audit.level);
    if (lvl >= 0 && lvl < 5)
      ++counts[lvl];
    if (hasFailThreshold && lvl >= static_cast<int>(failThreshold))
      thresholdExceeded = true;
  }

  if (format == Format::Json) {
    writeStdoutPayload(lnk::batchToJson(items));
  } else if (format == Format::Csv) {
    const QString csv = lnk::batchToCsv(items);
    writeStdout(csv);
    if (!csv.endsWith(QLatin1Char('\n')))
      writeStdoutLine();
  } else if (format == Format::Markdown) {
    writeStdoutLine(lnk::batchToMarkdown(items));
  } else {
    for (const auto &item : items) {
      const QString displayPath =
          item.relativePath.isEmpty() ? item.filePath : item.relativePath;
      if (!item.error.isEmpty()) {
        writeStdoutLine(
            QStringLiteral("[ERROR]    %1 — %2").arg(displayPath, item.error));
        continue;
      }
      const QString riskTag =
          QStringLiteral("[%1]")
              .arg(lnk::riskLevelName(item.audit.level).toUpper())
              .leftJustified(10, QLatin1Char(' '));
      const QString target = item.report.link.target.isEmpty()
                                 ? QStringLiteral("Unresolved")
                                 : item.report.link.target;
      writeStdoutLine(QStringLiteral("%1 %2 (%3, score %4) -> %5")
                          .arg(riskTag, displayPath, item.kind)
                          .arg(item.audit.score)
                          .arg(target));
      for (const auto &f : item.audit.findings) {
        QString detail =
            QStringLiteral("           - [%1] %2: %3")
                .arg(lnk::riskLevelName(f.severity), f.ruleId, f.title);
        if (!f.detail.isEmpty())
          detail += QStringLiteral(" (%1)").arg(f.detail);
        writeStdoutLine(detail);
      }
    }
    writeStdoutLine(
        QStringLiteral(
            "Scanned %1 file(s): %2 clean, %3 low, %4 medium, %5 high, %6 critical, %7 error(s).")
            .arg(items.size())
            .arg(counts[0])
            .arg(counts[1])
            .arg(counts[2])
            .arg(counts[3])
            .arg(counts[4])
            .arg(errorCount));
  }

  if (thresholdExceeded)
    return 2;
  if (!items.isEmpty() && errorCount == items.size())
    return 1;
  return 0;
}

int cmdCreate(const QStringList &args) {
  QString outputPath;
  QString target;
  QString arguments;
  QString workdir;
  QString desc;
  QString icon;
  qint32 iconIndex = 0;
  quint32 show = 1;
  QString hotkeyStr;
  bool isDir = false;
  bool isAdmin = false;
  bool endOfOptions = false;
  QStringList positional;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printCreateHelp();
        return 0;
      }
      if (arg == QLatin1String("--dir")) {
        isDir = true;
        continue;
      }
      if (arg == QLatin1String("--admin")) {
        isAdmin = true;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--target"), val, err) ||
          matchOption(args, i, QStringLiteral("--url"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        target = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--args"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        arguments = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--workdir"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        workdir = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--desc"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        desc = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--icon"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        icon = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--icon-index"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        if (!parseIntStrict(val, iconIndex)) {
          writeStderrLine(QStringLiteral("Invalid --icon-index: %1").arg(val));
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--window"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        const QString lower = val.trimmed().toLower();
        if (lower == QLatin1String("normal")) {
          show = 1;
        } else if (lower == QLatin1String("maximized")) {
          show = 3;
        } else if (lower == QLatin1String("minimized")) {
          show = 7;
        } else {
          writeStderrLine(
              QStringLiteral("Invalid --window value '%1' (expected normal|maximized|minimized).")
                  .arg(val));
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--hotkey"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        hotkeyStr = val;
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 1) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli create <output> --target <path> [options]"));
    return 1;
  }
  outputPath = positional.first();

  if (target.trimmed().isEmpty()) {
    writeStderrLine(QStringLiteral("Missing required option: --target <path>"));
    return 1;
  }

  quint16 hotKey = 0;
  if (!hotkeyStr.trimmed().isEmpty() &&
      hotkeyStr.trimmed().compare(QStringLiteral("none"), Qt::CaseInsensitive) !=
          0) {
    hotKey = lnk::parseHotKey(hotkeyStr);
    if (hotKey == 0) {
      writeStderrLine(QStringLiteral("Invalid --hotkey: %1").arg(hotkeyStr));
      return 1;
    }
  }

  QByteArray bytes;
  try {
    if (outputPath.endsWith(QStringLiteral(".url"), Qt::CaseInsensitive)) {
      lnk::UrlShortcut shortcut;
      shortcut.url = target;
      shortcut.iconFile = icon;
      shortcut.iconIndex = iconIndex;
      shortcut.workingDir = workdir;
      shortcut.hotKey = hotKey;
      bytes = lnk::generateUrl(shortcut);
    } else {
      lnk::Shortcut link;
      link.target = target;
      link.description = desc;
      link.workingDir = workdir;
      link.arguments = arguments;
      link.icon = icon;
      link.iconIndex = iconIndex;
      link.show = show;
      link.hotKey = hotKey;
      link.directory = isDir;
      link.runAsAdmin = isAdmin;
      bytes = lnk::generate(link);
    }
  } catch (const std::invalid_argument &e) {
    writeStderrLine(QString::fromUtf8(e.what()));
    return 1;
  }

  QString error;
  if (!writeFileAtomic(outputPath, bytes, error)) {
    writeStderrLine(error);
    return 1;
  }

  writeStdoutLine(QStringLiteral("Created %1 (%2 bytes)")
                      .arg(outputPath)
                      .arg(bytes.size()));
  return 0;
}

int cmdSanitize(const QStringList &args) {
  lnk::ParseOptions options;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printSanitizeHelp();
        return 0;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 2) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli sanitize <input.lnk> <output.lnk> [--cp <N>]"));
    return 1;
  }

  const QString &inputPath = positional[0];
  const QString &outputPath = positional[1];

  QByteArray raw;
  QString error;
  if (!readFileBytes(inputPath, options.maxMiB, raw, error)) {
    writeStderrLine(error);
    return 1;
  }

  try {
    const auto report = lnk::parse(raw, options);
    lnk::Shortcut clean = report.link;
    if (clean.show != 1 && clean.show != 3 && clean.show != 7)
      clean.show = 1;
    const QByteArray sanitized = lnk::generate(clean);
    if (!writeFileAtomic(outputPath, sanitized, error)) {
      writeStderrLine(error);
      return 1;
    }

    QStringList stripped;
    if (report.tracker.valid) {
      if (!report.tracker.machineId.isEmpty())
        stripped << QStringLiteral("Machine ID (%1)").arg(report.tracker.machineId);
      else
        stripped << QStringLiteral("TrackerDataBlock");
    }
    if (report.trailingSize > 0)
      stripped << QStringLiteral("%1 overlay bytes").arg(report.trailingSize);

    QString msg = QStringLiteral("Sanitized %1 -> %2 (%3 -> %4 bytes)")
                      .arg(inputPath, outputPath)
                      .arg(raw.size())
                      .arg(sanitized.size());
    if (!stripped.isEmpty())
      msg += QStringLiteral(" [stripped: %1]").arg(stripped.join(QStringLiteral(", ")));
    writeStdoutLine(msg);
    return 0;
  } catch (const std::invalid_argument &e) {
    writeStderrLine(QString::fromUtf8(e.what()));
    return 1;
  }
}

int cmdDiff(const QStringList &args) {
  enum class Format { Text, Json, Markdown };
  Format format = Format::Text;
  bool formatSet = false;
  bool onlyDiff = false;
  lnk::ParseOptions options;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printDiffHelp();
        return 0;
      }
      if (arg == QLatin1String("--json")) {
        if (formatSet && format != Format::Json) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Json;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--markdown") || arg == QLatin1String("--md")) {
        if (formatSet && format != Format::Markdown) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Markdown;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--only-diff")) {
        onlyDiff = true;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 2) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli diff <left> <right> [--json|--markdown] [--only-diff] [--cp <N>]"));
    return 1;
  }

  const QString &leftPath = positional[0];
  const QString &rightPath = positional[1];

  lnk::Report leftReport, rightReport;
  QString error;
  if (!loadShortcutOrUrlReport(leftPath, options, leftReport, error) ||
      !loadShortcutOrUrlReport(rightPath, options, rightReport, error)) {
    writeStderrLine(error);
    return 1;
  }

  auto diff = lnk::diffReports(leftReport, rightReport, leftPath, rightPath);
  if (onlyDiff) {
    QList<lnk::DiffRow> filtered;
    for (const auto &row : diff.rows) {
      if (row.kind != lnk::DiffKind::Unchanged)
        filtered.append(row);
    }
    diff.rows = std::move(filtered);
  }

  if (format == Format::Json) {
    writeStdoutPayload(lnk::diffToJson(diff));
    return 0;
  }
  if (format == Format::Markdown) {
    writeStdoutLine(lnk::diffToMarkdown(diff));
    return 0;
  }

  writeStdoutLine(QStringLiteral("Left:    %1 (%2 bytes%3)")
                      .arg(diff.leftLabel)
                      .arg(diff.leftSize)
                      .arg(diff.leftSha256.isEmpty()
                               ? QString()
                               : QStringLiteral(", SHA-256: ") + diff.leftSha256));
  writeStdoutLine(QStringLiteral("Right:   %1 (%2 bytes%3)")
                      .arg(diff.rightLabel)
                      .arg(diff.rightSize)
                      .arg(diff.rightSha256.isEmpty()
                               ? QString()
                               : QStringLiteral(", SHA-256: ") + diff.rightSha256));
  writeStdoutLine(
      QStringLiteral("Summary: %1 changed, %2 added, %3 removed")
          .arg(diff.changedCount)
          .arg(diff.addedCount)
          .arg(diff.removedCount));

  if (diff.rows.isEmpty()) {
    writeStdoutLine(QStringLiteral("No differences."));
    return 0;
  }

  qsizetype secWidth = 7;
  qsizetype fieldWidth = 5;
  for (const auto &row : diff.rows) {
    secWidth = std::max(secWidth, row.section.size());
    fieldWidth = std::max(fieldWidth, row.field.size());
  }
  secWidth = std::min<qsizetype>(secWidth, 24);
  fieldWidth = std::min<qsizetype>(fieldWidth, 28);

  writeStdoutLine();
  writeStdoutLine(
      QStringLiteral("ST  %1  %2  LEFT -> RIGHT")
          .arg(QStringLiteral("SECTION").leftJustified(secWidth))
          .arg(QStringLiteral("FIELD").leftJustified(fieldWidth)));
  writeStdoutLine(QString(secWidth + fieldWidth + 24, QChar(u'-')));

  for (const auto &row : diff.rows) {
    const QString sym = diffKindSymbol(row.kind);
    QString detail;
    switch (row.kind) {
    case lnk::DiffKind::Unchanged:
      detail = row.leftValue;
      break;
    case lnk::DiffKind::Added:
      detail = QStringLiteral("(none) -> %1").arg(row.rightValue);
      break;
    case lnk::DiffKind::Removed:
      detail = QStringLiteral("%1 -> (none)").arg(row.leftValue);
      break;
    case lnk::DiffKind::Changed:
      detail = QStringLiteral("%1 -> %2").arg(row.leftValue, row.rightValue);
      break;
    }
    writeStdoutLine(
        QStringLiteral("[%1] %2  %3  %4")
            .arg(sym, row.section.leftJustified(secWidth),
                 row.field.leftJustified(fieldWidth), detail));
  }
  return 0;
}

int cmdMigrate(const QStringList &args) {
  QString findText;
  QString replaceText;
  bool hasFind = false;
  bool hasReplace = false;
  QString outDir;
  bool dryRun = false;
  bool caseSensitive = false;
  bool jsonOut = false;
  bool recursive = true;
  lnk::ParseOptions options;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printMigrateHelp();
        return 0;
      }
      if (arg == QLatin1String("--dry-run")) {
        dryRun = true;
        continue;
      }
      if (arg == QLatin1String("--case-sensitive")) {
        caseSensitive = true;
        continue;
      }
      if (arg == QLatin1String("--json")) {
        jsonOut = true;
        continue;
      }
      if (arg == QLatin1String("--no-recursive")) {
        recursive = false;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--find"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        findText = val;
        hasFind = true;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--replace"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        replaceText = val;
        hasReplace = true;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--out"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        outDir = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 1) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli migrate <dir> --find <old> --replace <new> [options]"));
    return 1;
  }
  if (!hasFind || findText.isEmpty()) {
    writeStderrLine(QStringLiteral("Missing required non-empty option: --find <old>"));
    return 1;
  }
  if (!hasReplace) {
    writeStderrLine(QStringLiteral("Missing required option: --replace <new>"));
    return 1;
  }

  const QString &inputDir = positional.first();
  if (!QFileInfo::exists(inputDir)) {
    writeStderrLine(QStringLiteral("Path not found: %1").arg(inputDir));
    return 1;
  }

  const auto items = lnk::scanPaths({inputDir}, recursive, options);
  const auto changes = lnk::previewMigration(
      items, findText, replaceText,
      caseSensitive ? Qt::CaseSensitive : Qt::CaseInsensitive);

  lnk::MigrationResult result;
  if (dryRun) {
    result.totalScanned = static_cast<int>(items.size());
    result.matched = static_cast<int>(changes.size());
    result.written = 0;
    result.changes = changes;
  } else {
    result = lnk::applyMigration(changes, outDir);
    if (result.totalScanned == 0)
      result.totalScanned = static_cast<int>(items.size());
    if (result.matched == 0)
      result.matched = static_cast<int>(changes.size());
  }

  if (jsonOut) {
    QJsonObject root;
    root[QStringLiteral("dryRun")] = dryRun;
    root[QStringLiteral("find")] = findText;
    root[QStringLiteral("replace")] = replaceText;
    root[QStringLiteral("caseSensitive")] = caseSensitive;
    root[QStringLiteral("outputDir")] = outDir;
    root[QStringLiteral("totalScanned")] = result.totalScanned;
    root[QStringLiteral("matched")] = result.matched;
    root[QStringLiteral("written")] = result.written;

    QJsonArray changeArr;
    for (const auto &c : result.changes) {
      QJsonObject obj;
      obj[QStringLiteral("filePath")] = c.filePath;
      obj[QStringLiteral("relativePath")] = c.relativePath;
      obj[QStringLiteral("targetChanged")] = c.targetChanged;
      obj[QStringLiteral("workingDirChanged")] = c.workingDirChanged;
      obj[QStringLiteral("iconChanged")] = c.iconChanged;
      obj[QStringLiteral("originalTarget")] = c.original.target;
      obj[QStringLiteral("updatedTarget")] = c.updated.target;
      obj[QStringLiteral("originalWorkingDir")] = c.original.workingDir;
      obj[QStringLiteral("updatedWorkingDir")] = c.updated.workingDir;
      obj[QStringLiteral("originalIcon")] = c.original.icon;
      obj[QStringLiteral("updatedIcon")] = c.updated.icon;
      changeArr.append(obj);
    }
    root[QStringLiteral("changes")] = changeArr;

    QJsonArray errArr;
    for (const QString &e : result.errors)
      errArr.append(e);
    root[QStringLiteral("errors")] = errArr;

    writeStdoutPayload(QJsonDocument(root).toJson(QJsonDocument::Indented));
  } else {
    for (const auto &c : result.changes) {
      const QString label =
          c.relativePath.isEmpty() ? c.filePath : c.relativePath;
      writeStdoutLine(label);
      if (c.targetChanged) {
        writeStdoutLine(QStringLiteral("  Target:     %1 -> %2")
                            .arg(c.original.target, c.updated.target));
      }
      if (c.workingDirChanged) {
        writeStdoutLine(QStringLiteral("  WorkingDir: %1 -> %2")
                            .arg(c.original.workingDir, c.updated.workingDir));
      }
      if (c.iconChanged) {
        writeStdoutLine(QStringLiteral("  Icon:       %1 -> %2")
                            .arg(c.original.icon, c.updated.icon));
      }
    }
    for (const QString &e : result.errors)
      writeStderrLine(QStringLiteral("Error: %1").arg(e));

    if (dryRun) {
      writeStdoutLine(
          QStringLiteral("Dry run: %1 of %2 shortcut(s) matched (no files written).")
              .arg(result.matched)
              .arg(result.totalScanned));
    } else {
      writeStdoutLine(
          QStringLiteral("Migrated %1 of %2 matched shortcut(s) (scanned %3).")
              .arg(result.written)
              .arg(result.matched)
              .arg(result.totalScanned));
    }
  }

  return result.errors.isEmpty() ? 0 : 1;
}

int cmdJumpList(const QStringList &args) {
  enum class Format { Text, Json, Markdown };
  Format format = Format::Text;
  bool formatSet = false;
  QString extractDir;
  lnk::ParseOptions options;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printJumpListHelp();
        return 0;
      }
      if (arg == QLatin1String("--json")) {
        if (formatSet && format != Format::Json) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Json;
        formatSet = true;
        continue;
      }
      if (arg == QLatin1String("--markdown") || arg == QLatin1String("--md")) {
        if (formatSet && format != Format::Markdown) {
          writeStderrLine(QStringLiteral("Conflicting output formats."));
          return 1;
        }
        format = Format::Markdown;
        formatSet = true;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--extract-dir"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        if (val.isEmpty()) {
          writeStderrLine(
              QStringLiteral("--extract-dir requires a non-empty directory path."));
          return 1;
        }
        extractDir = val;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--cp"), val, err)) {
        if (!err.isEmpty() || !parseCodePage(val, options.codePage, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--max-mib"), val, err)) {
        if (!err.isEmpty() || !parseMaxMiB(val, options.maxMiB, err)) {
          writeStderrLine(err);
          return 1;
        }
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 1) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli jumplist <file> [--json] [--extract-dir <dir>]"));
    return 1;
  }

  const QString &filePath = positional.first();
  QByteArray data;
  QString error;
  if (!readFileBytes(filePath, options.maxMiB, data, error)) {
    writeStderrLine(error);
    return 1;
  }

  try {
    const auto jl =
        lnk::parseJumpList(data, QFileInfo(filePath).fileName(), options);

    if (!extractDir.isEmpty()) {
      QDir dir(extractDir);
      if (!dir.exists() && !QDir().mkpath(extractDir)) {
        writeStderrLine(
            QStringLiteral("Cannot create extract directory: %1").arg(extractDir));
        return 1;
      }
      int extracted = 0;
      for (qsizetype i = 0; i < jl.entries.size(); ++i) {
        const auto &entry = jl.entries[i];
        if (entry.lnkBytes.isEmpty())
          continue;
        QString safeName = sanitizeFileComponent(entry.streamName);
        if (safeName.endsWith(QStringLiteral(".lnk"), Qt::CaseInsensitive))
          safeName.chop(4);
        const QString outFileName =
            QStringLiteral("%1_%2.lnk")
                .arg(i + 1, 3, 10, QLatin1Char('0'))
                .arg(safeName);
        const QString outPath = dir.filePath(outFileName);
        if (!writeFileAtomic(outPath, entry.lnkBytes, error)) {
          writeStderrLine(error);
          return 1;
        }
        ++extracted;
      }
      writeStderrLine(QStringLiteral("Extracted %1 embedded .lnk file(s) to %2")
                          .arg(extracted)
                          .arg(extractDir));
    }

    if (format == Format::Json)
      writeStdoutPayload(lnk::jumpListToJson(jl));
    else if (format == Format::Markdown)
      writeStdoutLine(formatJumpListMarkdown(filePath, jl));
    else
      writeStdoutLine(formatJumpListText(filePath, jl));
    return 0;
  } catch (const std::invalid_argument &e) {
    writeStderrLine(QString::fromUtf8(e.what()));
    return 1;
  }
}

int cmdIcon(const QStringList &args) {
  bool listMode = false;
  bool indexSet = false;
  bool jsonOut = false;
  qint32 index = 0;
  QString outPath;
  QStringList positional;
  bool endOfOptions = false;

  for (int i = 0; i < args.size(); ++i) {
    const QString &arg = args[i];
    if (!endOfOptions) {
      if (arg == QLatin1String("--")) {
        endOfOptions = true;
        continue;
      }
      if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
        printIconHelp();
        return 0;
      }
      if (arg == QLatin1String("--list")) {
        listMode = true;
        continue;
      }
      if (arg == QLatin1String("--json")) {
        jsonOut = true;
        continue;
      }
      QString val, err;
      if (matchOption(args, i, QStringLiteral("--index"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        if (!parseIntStrict(val, index)) {
          writeStderrLine(QStringLiteral("Invalid --index: %1").arg(val));
          return 1;
        }
        indexSet = true;
        continue;
      }
      if (matchOption(args, i, QStringLiteral("--out"), val, err)) {
        if (!err.isEmpty()) {
          writeStderrLine(err);
          return 1;
        }
        if (val.isEmpty()) {
          writeStderrLine(
              QStringLiteral("--out requires a non-empty output file path."));
          return 1;
        }
        outPath = val;
        continue;
      }
      if (arg.startsWith(QLatin1Char('-')) && arg.size() > 1) {
        writeStderrLine(QStringLiteral("Unknown option: %1").arg(arg));
        return 1;
      }
    }
    positional.append(arg);
  }

  if (positional.size() != 1) {
    writeStderrLine(
        QStringLiteral("Usage: lnk-cli icon <source> [--list] [--index <N>] [--out <file.png>]"));
    return 1;
  }

  const QString &sourcePath = positional.first();
  QFileInfo fi(sourcePath);
  if (!fi.exists() || fi.isDir()) {
    writeStderrLine(QStringLiteral("Icon source file not found: %1").arg(sourcePath));
    return 1;
  }

  try {
    if (listMode || (outPath.isEmpty() && !indexSet)) {
      const auto groups = lnk::listIcons(sourcePath);
      if (jsonOut) {
        QJsonArray arr;
        for (const auto &g : groups) {
          QJsonObject obj;
          obj[QStringLiteral("index")] = g.index;
          obj[QStringLiteral("resourceId")] = static_cast<qint64>(g.resourceId);
          obj[QStringLiteral("frameCount")] = g.frameCount;
          obj[QStringLiteral("sizes")] = g.sizesSummary;
          arr.append(obj);
        }
        writeStdoutPayload(QJsonDocument(arr).toJson(QJsonDocument::Indented));
      } else if (groups.isEmpty()) {
        writeStdoutLine(QStringLiteral("No icon groups found in %1.").arg(sourcePath));
      } else {
        writeStdoutLine(QStringLiteral("INDEX  RES_ID    FRAMES  SIZES"));
        writeStdoutLine(QStringLiteral("----------------------------------------------"));
        for (const auto &g : groups) {
          const QString resText =
              g.resourceId ? QStringLiteral("-%1").arg(g.resourceId)
                           : QStringLiteral("-");
          writeStdoutLine(QStringLiteral("%1  %2  %3  %4")
                              .arg(QString::number(g.index).leftJustified(5))
                              .arg(resText.leftJustified(8))
                              .arg(QString::number(g.frameCount).leftJustified(6))
                              .arg(g.sizesSummary));
        }
      }
      if (outPath.isEmpty())
        return 0;
    }

    if (outPath.isEmpty()) {
      const auto frames = lnk::readIconFrames(sourcePath, index);
      if (jsonOut) {
        QJsonArray arr;
        for (const auto &f : frames) {
          QJsonObject obj;
          obj[QStringLiteral("width")] = f.width;
          obj[QStringLiteral("height")] = f.height;
          obj[QStringLiteral("bitCount")] = f.bitCount;
          arr.append(obj);
        }
        writeStdoutPayload(QJsonDocument(arr).toJson(QJsonDocument::Indented));
      } else {
        writeStdoutLine(QStringLiteral("Icon index %1: %2 frame(s)")
                            .arg(index)
                            .arg(frames.size()));
        for (const auto &f : frames) {
          writeStdoutLine(QStringLiteral("  %1x%2 (%3 bpp)")
                              .arg(f.width)
                              .arg(f.height)
                              .arg(f.bitCount));
        }
      }
      return 0;
    }

    const QImage image = lnk::readIcon(sourcePath, index);
    if (image.isNull()) {
      writeStderrLine(QStringLiteral("Failed to decode icon at index %1.").arg(index));
      return 1;
    }

    QFileInfo outInfo(outPath);
    const QString parentDir = outInfo.dir().path();
    if (!parentDir.isEmpty() && !outInfo.dir().exists() &&
        !QDir().mkpath(parentDir)) {
      writeStderrLine(
          QStringLiteral("Cannot create parent directory for %1.").arg(outPath));
      return 1;
    }

    QSaveFile outFile(outPath);
    if (!outFile.open(QIODevice::WriteOnly)) {
      writeStderrLine(QStringLiteral("Cannot open %1 for writing: %2")
                          .arg(outPath, outFile.errorString()));
      return 1;
    }
    if (!image.save(&outFile, "PNG")) {
      writeStderrLine(
          QStringLiteral("Failed to encode PNG output for %1.").arg(outPath));
      return 1;
    }
    if (!outFile.commit()) {
      writeStderrLine(QStringLiteral("Cannot commit %1: %2")
                          .arg(outPath, outFile.errorString()));
      return 1;
    }

    const QString msg = QStringLiteral("Exported icon (index %1, %2x%3) to %4")
                            .arg(index)
                            .arg(image.width())
                            .arg(image.height())
                            .arg(outPath);
    if (listMode && jsonOut)
      writeStderrLine(msg);
    else
      writeStdoutLine(msg);
    return 0;
  } catch (const std::invalid_argument &e) {
    writeStderrLine(QString::fromUtf8(e.what()));
    return 1;
  }
}

int dispatchHelp(const QString &topic) {
  if (topic.isEmpty()) {
    printGlobalHelp(false);
    return 0;
  }
  if (topic == QLatin1String("inspect")) {
    printInspectHelp();
    return 0;
  }
  if (topic == QLatin1String("audit")) {
    printAuditHelp();
    return 0;
  }
  if (topic == QLatin1String("create")) {
    printCreateHelp();
    return 0;
  }
  if (topic == QLatin1String("sanitize")) {
    printSanitizeHelp();
    return 0;
  }
  if (topic == QLatin1String("diff")) {
    printDiffHelp();
    return 0;
  }
  if (topic == QLatin1String("migrate")) {
    printMigrateHelp();
    return 0;
  }
  if (topic == QLatin1String("jumplist")) {
    printJumpListHelp();
    return 0;
  }
  if (topic == QLatin1String("icon")) {
    printIconHelp();
    return 0;
  }
  writeStderrLine(QStringLiteral("Unknown command: %1").arg(topic));
  return 1;
}

} // namespace

int main(int argc, char **argv) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName(QStringLiteral("lnk-cli"));
  QCoreApplication::setOrganizationName(QStringLiteral("MMitsuha"));
  QCoreApplication::setApplicationVersion(QString::fromLatin1(kVersion));

  const QStringList allArgs = QCoreApplication::arguments();
  if (allArgs.size() <= 1) {
    printGlobalHelp(true);
    return 1;
  }

  const QString &cmd = allArgs[1];
  const QStringList subArgs = allArgs.mid(2);

  try {
    if (cmd == QLatin1String("-h") || cmd == QLatin1String("--help")) {
      printGlobalHelp(false);
      return 0;
    }
    if (cmd == QLatin1String("help")) {
      return dispatchHelp(subArgs.isEmpty() ? QString() : subArgs.first());
    }
    if (cmd == QLatin1String("--version") || cmd == QLatin1String("-V")) {
      writeStdoutLine(
          QStringLiteral("lnk-cli %1").arg(QString::fromLatin1(kVersion)));
      return 0;
    }
    if (cmd == QLatin1String("inspect"))
      return cmdInspect(subArgs);
    if (cmd == QLatin1String("audit"))
      return cmdAudit(subArgs);
    if (cmd == QLatin1String("create"))
      return cmdCreate(subArgs);
    if (cmd == QLatin1String("sanitize"))
      return cmdSanitize(subArgs);
    if (cmd == QLatin1String("diff"))
      return cmdDiff(subArgs);
    if (cmd == QLatin1String("migrate"))
      return cmdMigrate(subArgs);
    if (cmd == QLatin1String("jumplist"))
      return cmdJumpList(subArgs);
    if (cmd == QLatin1String("icon"))
      return cmdIcon(subArgs);

    writeStderrLine(QStringLiteral("Unknown command: %1").arg(cmd));
    writeStderrLine(QStringLiteral("Run 'lnk-cli --help' for usage."));
    return 1;
  } catch (const std::exception &e) {
    writeStderrLine(QStringLiteral("Error: %1").arg(QString::fromUtf8(e.what())));
    return 1;
  }
}
