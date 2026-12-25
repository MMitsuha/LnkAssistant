#pragma once

#include "lnk.h"

namespace lnk {

enum class DiffKind { Unchanged, Added, Removed, Changed };

struct DiffRow {
  QString section;
  QString field;
  QString leftValue;
  QString rightValue;
  DiffKind kind = DiffKind::Unchanged;
};

struct DiffReport {
  QString leftLabel;
  QString rightLabel;
  qsizetype leftSize = 0;
  qsizetype rightSize = 0;
  QString leftSha256;
  QString rightSha256;
  int addedCount = 0;
  int removedCount = 0;
  int changedCount = 0;
  QList<DiffRow> rows;
};

DiffReport diffReports(const Report &left, const Report &right,
                       const QString &leftLabel = "Left",
                       const QString &rightLabel = "Right");

} // namespace lnk
