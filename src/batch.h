#pragma once

#include "lnk.h"
#include "security.h"

namespace lnk {

struct BatchItem {
  QString filePath;
  QString relativePath;
  QString kind; // "lnk" or "url"
  Report report;
  AuditReport audit;
  QString error;
};

struct MigrationChange {
  QString filePath;
  QString relativePath;
  Shortcut original;
  Shortcut updated;
  bool targetChanged = false;
  bool workingDirChanged = false;
  bool iconChanged = false;

  bool anyChange() const {
    return targetChanged || workingDirChanged || iconChanged;
  }
};

struct MigrationResult {
  int totalScanned = 0;
  int matched = 0;
  int written = 0;
  QStringList errors;
  QList<MigrationChange> changes;
};

QList<BatchItem> scanPaths(const QStringList &paths, bool recursive = true,
                           ParseOptions options = {});
QList<MigrationChange>
previewMigration(const QList<BatchItem> &items, const QString &findText,
                 const QString &replaceText,
                 Qt::CaseSensitivity cs = Qt::CaseInsensitive);
MigrationResult applyMigration(const QList<MigrationChange> &changes,
                               const QString &outputDir = {});

} // namespace lnk
