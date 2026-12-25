#include "diff.h"
#include <QHash>
#include <QList>
#include <QSet>

namespace lnk {
namespace {

struct OccurrenceKey {
  QString name;
  int occurrence = 0;

  bool operator==(const OccurrenceKey &other) const = default;
};

size_t qHash(const OccurrenceKey &key, size_t seed = 0) noexcept {
  return qHashMulti(seed, key.name, key.occurrence);
}

QString formatOccurrenceLabel(const QString &name, int occurrence) {
  return occurrence == 0 ? name : QString("%1 #%2").arg(name).arg(occurrence + 1);
}

QString showModeName(quint32 show) {
  if (show == 3)
    return "Maximized";
  if (show == 7)
    return "Minimized";
  if (show == 1)
    return "Normal";
  return QString::number(show);
}

QHash<OccurrenceKey, const Section *>
indexSections(const QList<Section> &sections, QList<OccurrenceKey> &order) {
  QHash<QString, int> counts;
  QHash<OccurrenceKey, const Section *> map;
  for (const auto &section : sections) {
    const int occ = counts[section.title]++;
    OccurrenceKey key{section.title, occ};
    map.insert(key, &section);
    order.append(std::move(key));
  }
  return map;
}

QHash<OccurrenceKey, QString> indexFields(const Section *section,
                                          QList<OccurrenceKey> &order) {
  QHash<QString, int> counts;
  QHash<OccurrenceKey, QString> map;
  if (!section)
    return map;
  for (const auto &[name, value] : section->fields) {
    const int occ = counts[name]++;
    OccurrenceKey key{name, occ};
    map.insert(key, value);
    order.append(std::move(key));
  }
  return map;
}

} // namespace

DiffReport diffReports(const Report &left, const Report &right,
                       const QString &leftLabel, const QString &rightLabel) {
  DiffReport out;
  out.leftLabel = leftLabel;
  out.rightLabel = rightLabel;
  out.leftSize = left.fileSize;
  out.rightSize = right.fileSize;
  out.leftSha256 = left.fileSha256;
  out.rightSha256 = right.fileSha256;

  auto addRow = [&](const QString &section, const QString &field,
                    const QString &leftVal, const QString &rightVal) {
    if (leftVal.isEmpty() && rightVal.isEmpty())
      return;
    DiffKind kind = DiffKind::Unchanged;
    if (leftVal.isEmpty()) {
      kind = DiffKind::Added;
      out.addedCount++;
    } else if (rightVal.isEmpty()) {
      kind = DiffKind::Removed;
      out.removedCount++;
    } else if (leftVal != rightVal) {
      kind = DiffKind::Changed;
      out.changedCount++;
    }
    out.rows.append({section, field, leftVal, rightVal, kind});
  };

  auto trailingText = [](const Report &r) -> QString {
    return r.trailingSize > 0 ? QString::number(r.trailingSize) : QString();
  };

  const QString summarySection = QStringLiteral("Summary");
  addRow(summarySection, "Target", left.link.target, right.link.target);
  addRow(summarySection, "Effective command", effectiveCommand(left.link),
         effectiveCommand(right.link));
  addRow(summarySection, "Description", left.link.description,
         right.link.description);
  addRow(summarySection, "Working directory", left.link.workingDir,
         right.link.workingDir);
  addRow(summarySection, "Arguments", left.link.arguments,
         right.link.arguments);
  addRow(summarySection, "Icon location", left.link.icon, right.link.icon);
  addRow(summarySection, "Icon index", QString::number(left.link.iconIndex),
         QString::number(right.link.iconIndex));
  addRow(summarySection, "Window", showModeName(left.link.show),
         showModeName(right.link.show));
  addRow(summarySection, "Hotkey", formatHotKey(left.link.hotKey),
         formatHotKey(right.link.hotKey));
  addRow(summarySection, "Directory", left.link.directory ? "Yes" : "No",
         right.link.directory ? "Yes" : "No");
  addRow(summarySection, "Run as admin", left.link.runAsAdmin ? "Yes" : "No",
         right.link.runAsAdmin ? "Yes" : "No");
  addRow(summarySection, "Machine ID", left.tracker.machineId,
         right.tracker.machineId);
  addRow(summarySection, "Tracker MAC", left.tracker.macAddress,
         right.tracker.macAddress);
  addRow(summarySection, "Trailing bytes", trailingText(left),
         trailingText(right));

  QList<OccurrenceKey> leftSectionOrder;
  QList<OccurrenceKey> rightSectionOrder;
  const auto leftSections = indexSections(left.sections, leftSectionOrder);
  const auto rightSections = indexSections(right.sections, rightSectionOrder);

  QList<OccurrenceKey> allSections = leftSectionOrder;
  QSet<OccurrenceKey> seenSections(leftSectionOrder.begin(),
                                   leftSectionOrder.end());
  for (const auto &key : rightSectionOrder) {
    if (!seenSections.contains(key)) {
      seenSections.insert(key);
      allSections.append(key);
    }
  }

  for (const auto &secKey : allSections) {
    const Section *leftSec = leftSections.value(secKey, nullptr);
    const Section *rightSec = rightSections.value(secKey, nullptr);
    const QString sectionTitle =
        formatOccurrenceLabel(secKey.name, secKey.occurrence);

    QList<OccurrenceKey> leftFieldOrder;
    QList<OccurrenceKey> rightFieldOrder;
    const auto leftFields = indexFields(leftSec, leftFieldOrder);
    const auto rightFields = indexFields(rightSec, rightFieldOrder);

    QList<OccurrenceKey> allFields = leftFieldOrder;
    QSet<OccurrenceKey> seenFields(leftFieldOrder.begin(),
                                   leftFieldOrder.end());
    for (const auto &key : rightFieldOrder) {
      if (!seenFields.contains(key)) {
        seenFields.insert(key);
        allFields.append(key);
      }
    }

    for (const auto &fieldKey : allFields) {
      const QString label =
          formatOccurrenceLabel(fieldKey.name, fieldKey.occurrence);
      addRow(sectionTitle, label, leftFields.value(fieldKey),
             rightFields.value(fieldKey));
    }
  }

  return out;
}

} // namespace lnk
