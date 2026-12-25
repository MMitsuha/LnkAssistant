#include "export.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>

namespace lnk {
namespace {

QString showModeName(quint32 show) {
  if (show == 3)
    return QStringLiteral("Maximized");
  if (show == 7)
    return QStringLiteral("Minimized");
  if (show == 1)
    return QStringLiteral("Normal");
  return QString::number(show);
}

QString diffKindName(DiffKind kind) {
  switch (kind) {
  case DiffKind::Unchanged:
    return QStringLiteral("unchanged");
  case DiffKind::Added:
    return QStringLiteral("added");
  case DiffKind::Removed:
    return QStringLiteral("removed");
  case DiffKind::Changed:
    return QStringLiteral("changed");
  }
  return QStringLiteral("unchanged");
}

QString diffKindTitle(DiffKind kind) {
  switch (kind) {
  case DiffKind::Unchanged:
    return QStringLiteral("Unchanged");
  case DiffKind::Added:
    return QStringLiteral("Added");
  case DiffKind::Removed:
    return QStringLiteral("Removed");
  case DiffKind::Changed:
    return QStringLiteral("Changed");
  }
  return QStringLiteral("Unchanged");
}

QJsonObject spanToJson(const ByteSpan &span) {
  return QJsonObject{
      {"offset", qint64(span.offset)},
      {"length", qint64(span.length)},
  };
}

QJsonObject summaryToJson(const Report &report) {
  return QJsonObject{
      {"target", report.link.target},
      {"effectiveCommand", effectiveCommand(report.link)},
      {"description", report.link.description},
      {"workingDir", report.link.workingDir},
      {"arguments", report.link.arguments},
      {"icon", report.link.icon},
      {"iconIndex", report.link.iconIndex},
      {"window", showModeName(report.link.show)},
      {"hotkey", formatHotKey(report.link.hotKey)},
      {"directory", report.link.directory},
      {"runAsAdmin", report.link.runAsAdmin},
      {"createdUtc", report.createdUtc},
      {"accessedUtc", report.accessedUtc},
      {"modifiedUtc", report.modifiedUtc},
  };
}

QJsonObject trackerToJson(const TrackerInfo &tracker) {
  return QJsonObject{
      {"machineId", tracker.machineId},
      {"droidVolume", tracker.droidVolume},
      {"droidObject", tracker.droidObject},
      {"birthVolume", tracker.birthVolume},
      {"birthObject", tracker.birthObject},
      {"macAddress", tracker.macAddress},
      {"birthMacAddress", tracker.birthMacAddress},
      {"createdUtc", tracker.createdUtc},
      {"birthCreatedUtc", tracker.birthCreatedUtc},
      {"clockSequence", tracker.clockSequence},
  };
}

QJsonObject trailingToJson(const Report &report) {
  return QJsonObject{
      {"offset", qint64(report.trailingOffset)},
      {"size", qint64(report.trailingSize)},
      {"magic", report.overlayMagic},
      {"sha256", report.overlaySha256},
  };
}

QJsonObject auditToJson(const AuditReport &audit) {
  QJsonArray findings;
  for (const auto &f : audit.findings) {
    findings.append(QJsonObject{
        {"severity", riskLevelName(f.severity)},
        {"ruleId", f.ruleId},
        {"title", f.title},
        {"detail", f.detail},
    });
  }
  return QJsonObject{
      {"level", riskLevelName(audit.level)},
      {"score", audit.score},
      {"findings", findings},
  };
}

QJsonArray sectionsToJson(const QList<Section> &sections) {
  QJsonArray arr;
  for (const auto &sec : sections) {
    QJsonArray fields;
    for (qsizetype i = 0; i < sec.fields.size(); ++i) {
      const auto &[name, value] = sec.fields[i];
      QJsonObject fieldObj{
          {"name", name},
          {"value", value},
      };
      if (i < sec.spans.size() && sec.spans[i].valid())
        fieldObj["span"] = spanToJson(sec.spans[i]);
      fields.append(fieldObj);
    }
    QJsonObject secObj{
        {"title", sec.title},
        {"fields", fields},
    };
    if (sec.span.valid())
      secObj["span"] = spanToJson(sec.span);
    arr.append(secObj);
  }
  return arr;
}

QJsonObject reportToJsonObject(const Report &report, const AuditReport *audit,
                               const QString &fileName) {
  QJsonObject root{
      {"fileName", fileName},
      {"fileSize", qint64(report.fileSize)},
      {"fileSha256", report.fileSha256},
      {"summary", summaryToJson(report)},
  };
  if (report.tracker.valid)
    root["tracker"] = trackerToJson(report.tracker);
  if (report.trailingSize > 0)
    root["trailing"] = trailingToJson(report);
  if (audit)
    root["audit"] = auditToJson(*audit);
  root["sections"] = sectionsToJson(report.sections);
  return root;
}

QString mdCell(QString text) {
  text.replace("\r\n", " ");
  text.replace('\n', ' ');
  text.replace('\r', ' ');
  text.replace('|', "\\|");
  return text;
}

QString csvEscape(const QString &value) {
  bool needsQuotes = false;
  for (QChar c : value) {
    if (c == ',' || c == '"' || c == '\n' || c == '\r') {
      needsQuotes = true;
      break;
    }
  }
  if (!needsQuotes)
    return value;
  QString out = value;
  out.replace('"', "\"\"");
  return '"' + out + '"';
}

} // namespace

QByteArray toJson(const Report &report, const AuditReport &audit,
                  const QString &fileName) {
  return QJsonDocument(reportToJsonObject(report, &audit, fileName))
      .toJson(QJsonDocument::Indented);
}

QString toMarkdown(const Report &report, const AuditReport &audit,
                   const QString &fileName) {
  QStringList lines;
  lines << (fileName.isEmpty() ? QStringLiteral("# Shortcut Report")
                               : QString("# Shortcut Report: %1").arg(fileName));
  lines << QString();

  QStringList meta;
  if (report.fileSize > 0)
    meta << QString("**File size:** %1 bytes").arg(report.fileSize);
  if (!report.fileSha256.isEmpty())
    meta << QString("**SHA-256:** `%1`").arg(report.fileSha256);
  if (!meta.isEmpty()) {
    lines << meta.join(" · ");
    lines << QString();
  }

  lines << QStringLiteral("## Summary");
  lines << QString();
  lines << QStringLiteral("| Field | Value |");
  lines << QStringLiteral("| --- | --- |");

  auto addSummaryRow = [&](const QString &name, const QString &value,
                           bool omitIfEmpty = false) {
    if (omitIfEmpty && value.isEmpty())
      return;
    lines << QString("| %1 | %2 |").arg(mdCell(name), mdCell(value));
  };

  addSummaryRow("Target", report.link.target);
  addSummaryRow("Effective command", effectiveCommand(report.link), true);
  addSummaryRow("Description", report.link.description, true);
  addSummaryRow("Working directory", report.link.workingDir, true);
  addSummaryRow("Arguments", report.link.arguments, true);
  addSummaryRow("Icon location", report.link.icon, true);
  addSummaryRow("Icon index", QString::number(report.link.iconIndex));
  addSummaryRow("Window", showModeName(report.link.show));
  addSummaryRow("Hotkey", formatHotKey(report.link.hotKey));
  addSummaryRow("Directory", report.link.directory ? "Yes" : "No");
  addSummaryRow("Run as admin", report.link.runAsAdmin ? "Yes" : "No");
  addSummaryRow("Created (UTC)", report.createdUtc, true);
  addSummaryRow("Accessed (UTC)", report.accessedUtc, true);
  addSummaryRow("Modified (UTC)", report.modifiedUtc, true);
  if (report.tracker.valid) {
    addSummaryRow("Machine ID", report.tracker.machineId, true);
    addSummaryRow("Tracker MAC", report.tracker.macAddress, true);
  }
  if (report.trailingSize > 0) {
    QString trailing = QString("%1 bytes (offset %2)")
                           .arg(report.trailingSize)
                           .arg(report.trailingOffset);
    if (!report.overlayMagic.isEmpty())
      trailing += QString(" · %1").arg(report.overlayMagic);
    addSummaryRow("Trailing bytes", trailing);
  }
  lines << QString();

  lines << QStringLiteral("## Security Audit");
  lines << QString();
  lines << QString("**Risk level:** %1 (score: %2)")
               .arg(riskLevelName(audit.level))
               .arg(audit.score);
  lines << QString();
  if (audit.findings.isEmpty()) {
    lines << QStringLiteral("No risk findings detected.");
  } else {
    for (const auto &finding : audit.findings) {
      QString entry = QString("- **[%1] %2**")
                          .arg(riskLevelName(finding.severity), finding.title);
      if (!finding.ruleId.isEmpty())
        entry += QString(" (`%1`)").arg(finding.ruleId);
      if (!finding.detail.isEmpty())
        entry += QString(": %1").arg(finding.detail);
      lines << entry;
    }
  }
  lines << QString();

  bool wroteSectionsHeader = false;
  for (const auto &sec : report.sections) {
    QList<QPair<QString, QString>> nonEmpty;
    for (const auto &field : sec.fields) {
      if (!field.second.isEmpty())
        nonEmpty.append(field);
    }
    if (nonEmpty.isEmpty())
      continue;
    if (!wroteSectionsHeader) {
      lines << QStringLiteral("## Sections");
      lines << QString();
      wroteSectionsHeader = true;
    }
    lines << QString("### %1").arg(sec.title);
    lines << QString();
    lines << QStringLiteral("| Field | Value |");
    lines << QStringLiteral("| --- | --- |");
    for (const auto &[name, value] : nonEmpty)
      lines << QString("| %1 | %2 |").arg(mdCell(name), mdCell(value));
    lines << QString();
  }

  return lines.join('\n');
}

QByteArray batchToJson(const QList<BatchItem> &items) {
  QJsonArray arr;
  int errorCount = 0;
  for (const auto &item : items) {
    if (!item.error.isEmpty())
      errorCount++;
    QJsonObject obj{
        {"filePath", item.filePath},
        {"relativePath", item.relativePath},
        {"kind", item.kind},
        {"error", item.error},
        {"fileSize", qint64(item.report.fileSize)},
        {"fileSha256", item.report.fileSha256},
    };
    if (item.error.isEmpty()) {
      obj["summary"] = summaryToJson(item.report);
      if (item.report.tracker.valid)
        obj["tracker"] = trackerToJson(item.report.tracker);
      if (item.report.trailingSize > 0)
        obj["trailing"] = trailingToJson(item.report);
      obj["audit"] = auditToJson(item.audit);
    }
    arr.append(obj);
  }
  QJsonObject root{
      {"count", static_cast<int>(items.size())},
      {"errorCount", errorCount},
      {"items", arr},
  };
  return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QString batchToCsv(const QList<BatchItem> &items) {
  QStringList lines;
  lines.reserve(items.size() + 1);
  lines << QStringLiteral(
      "File,Kind,Target,Arguments,WorkingDir,Risk,Score,MachineID,TrackerMAC,"
      "ModifiedUTC,Error");
  for (const auto &item : items) {
    const QString file =
        item.relativePath.isEmpty() ? item.filePath : item.relativePath;
    const QString risk =
        item.error.isEmpty() ? riskLevelName(item.audit.level) : QString();
    const QString score =
        item.error.isEmpty() ? QString::number(item.audit.score) : QString();
    const QStringList cols = {
        csvEscape(file),
        csvEscape(item.kind),
        csvEscape(item.report.link.target),
        csvEscape(item.report.link.arguments),
        csvEscape(item.report.link.workingDir),
        csvEscape(risk),
        csvEscape(score),
        csvEscape(item.report.tracker.machineId),
        csvEscape(item.report.tracker.macAddress),
        csvEscape(item.report.modifiedUtc),
        csvEscape(item.error),
    };
    lines << cols.join(',');
  }
  return lines.join('\n') + '\n';
}

QString batchToMarkdown(const QList<BatchItem> &items) {
  int errorCount = 0;
  for (const auto &item : items) {
    if (!item.error.isEmpty())
      errorCount++;
  }
  QStringList lines;
  lines << QStringLiteral("# Batch Scan Report");
  lines << QString();
  lines << QString("**Total files:** %1 · **Errors:** %2")
               .arg(items.size())
               .arg(errorCount);
  lines << QString();
  lines << QStringLiteral(
      "| File | Kind | Target | Arguments | Risk | Score | Machine ID | Error |");
  lines << QStringLiteral("| --- | --- | --- | --- | --- | --- | --- | --- |");
  for (const auto &item : items) {
    const QString file =
        item.relativePath.isEmpty() ? item.filePath : item.relativePath;
    const QString risk =
        item.error.isEmpty() ? riskLevelName(item.audit.level) : QString();
    const QString score =
        item.error.isEmpty() ? QString::number(item.audit.score) : QString();
    lines << QString("| %1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 |")
                 .arg(mdCell(file), mdCell(item.kind),
                      mdCell(item.report.link.target),
                      mdCell(item.report.link.arguments), mdCell(risk),
                      mdCell(score), mdCell(item.report.tracker.machineId),
                      mdCell(item.error));
  }
  lines << QString();
  return lines.join('\n');
}

QByteArray diffToJson(const DiffReport &diff) {
  QJsonArray rows;
  for (const auto &row : diff.rows) {
    rows.append(QJsonObject{
        {"section", row.section},
        {"field", row.field},
        {"left", row.leftValue},
        {"right", row.rightValue},
        {"kind", diffKindName(row.kind)},
    });
  }
  QJsonObject root{
      {"leftLabel", diff.leftLabel},
      {"rightLabel", diff.rightLabel},
      {"leftSize", qint64(diff.leftSize)},
      {"rightSize", qint64(diff.rightSize)},
      {"leftSha256", diff.leftSha256},
      {"rightSha256", diff.rightSha256},
      {"addedCount", diff.addedCount},
      {"removedCount", diff.removedCount},
      {"changedCount", diff.changedCount},
      {"rows", rows},
  };
  return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

QString diffToMarkdown(const DiffReport &diff) {
  QStringList lines;
  lines << QString("# Shortcut Diff: %1 vs %2")
               .arg(diff.leftLabel, diff.rightLabel);
  lines << QString();
  lines << QString("**Changes:** %1 changed · %2 added · %3 removed")
               .arg(diff.changedCount)
               .arg(diff.addedCount)
               .arg(diff.removedCount);
  if (diff.leftSize > 0 || diff.rightSize > 0) {
    lines << QString("**Sizes:** %1: %2 bytes · %3: %4 bytes")
                 .arg(diff.leftLabel)
                 .arg(diff.leftSize)
                 .arg(diff.rightLabel)
                 .arg(diff.rightSize);
  }
  if (!diff.leftSha256.isEmpty() || !diff.rightSha256.isEmpty()) {
    lines << QString("**SHA-256:** %1: `%2` · %3: `%4`")
                 .arg(diff.leftLabel, diff.leftSha256, diff.rightLabel,
                      diff.rightSha256);
  }
  lines << QString();
  lines << QString("| Status | Section | Field | %1 | %2 |")
               .arg(mdCell(diff.leftLabel), mdCell(diff.rightLabel));
  lines << QStringLiteral("| --- | --- | --- | --- | --- |");
  for (const auto &row : diff.rows) {
    lines << QString("| %1 | %2 | %3 | %4 | %5 |")
                 .arg(diffKindTitle(row.kind), mdCell(row.section),
                      mdCell(row.field), mdCell(row.leftValue),
                      mdCell(row.rightValue));
  }
  lines << QString();
  return lines.join('\n');
}

QByteArray jumpListToJson(const JumpListReport &jl) {
  QJsonArray warnings;
  for (const auto &w : jl.warnings)
    warnings.append(w);

  QJsonArray entries;
  for (const auto &e : jl.entries) {
    QJsonObject obj{
        {"streamName", e.streamName},
        {"category", e.category},
        {"pathHint", e.pathHint},
        {"hostname", e.hostname},
        {"lastAccessUtc", e.lastAccessUtc},
        {"accessCount", qint64(e.accessCount)},
        {"pinStatus", e.pinStatus},
        {"lnkSize", qint64(e.lnkBytes.size())},
        {"error", e.error},
    };
    if (e.error.isEmpty())
      obj["report"] = reportToJsonObject(e.report, nullptr, e.streamName);
    entries.append(obj);
  }

  QJsonObject root{
      {"format", jl.format},
      {"appId", jl.appId},
      {"entryCount", static_cast<int>(jl.entries.size())},
      {"warnings", warnings},
      {"entries", entries},
  };
  return QJsonDocument(root).toJson(QJsonDocument::Indented);
}

} // namespace lnk
