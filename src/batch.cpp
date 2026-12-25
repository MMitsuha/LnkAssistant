#include "batch.h"
#include "urlshortcut.h"
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <algorithm>
#include <exception>
#include <stdexcept>

namespace lnk {
namespace {

bool isSupportedBatchFile(const QString &path) {
  return path.endsWith(".lnk", Qt::CaseInsensitive) || isUrlFile(path);
}

BatchItem scanSingleFile(const QString &filePath, const QString &relativePath,
                         ParseOptions options) {
  BatchItem item;
  item.filePath = filePath;
  item.relativePath = relativePath;
  item.kind = isUrlFile(filePath) ? QStringLiteral("url") : QStringLiteral("lnk");

  if (options.maxMiB <= 0 || options.maxMiB > 256) {
    item.error = QStringLiteral("Shortcut exceeds the selected size limit.");
    return item;
  }

  QFile file(filePath);
  if (!file.open(QIODevice::ReadOnly)) {
    item.error = file.errorString();
    return item;
  }

  const qint64 limit = qint64(options.maxMiB) * 1024 * 1024;
  if (file.size() > limit) {
    item.error = QStringLiteral("File exceeds the selected read limit.");
    return item;
  }

  const QByteArray data = file.read(limit + 1);
  if (file.error() != QFileDevice::NoError) {
    item.error = file.errorString();
    return item;
  }
  if (data.size() > limit) {
    item.error = QStringLiteral("File exceeds the selected read limit.");
    return item;
  }

  const QString fileName = QFileInfo(filePath).fileName();
  try {
    if (item.kind == "url") {
      const auto urlShortcut = parseUrl(data);
      item.report = urlToReport(urlShortcut);
      item.audit = auditUrl(urlShortcut, fileName);
    } else {
      item.report = parse(data, options);
      item.audit = audit(item.report, fileName, data);
    }
  } catch (const std::invalid_argument &e) {
    item.error = QString::fromUtf8(e.what());
  } catch (const std::exception &e) {
    item.error = QString::fromUtf8(e.what());
  }
  return item;
}

} // namespace

QList<BatchItem> scanPaths(const QStringList &paths, bool recursive,
                           ParseOptions options) {
  QList<BatchItem> results;
  for (const QString &rawPath : paths) {
    if (rawPath.trimmed().isEmpty())
      continue;
    QFileInfo info(rawPath);
    if (!info.isShortcut() && info.isDir()) {
      if (info.isSymbolicLink())
        continue;
      const QString rootPath = info.absoluteFilePath();
      const QDir rootDir(rootPath);
      const QDirIterator::IteratorFlags iterFlags =
          recursive ? QDirIterator::Subdirectories
                    : QDirIterator::NoIteratorFlags;
      QDirIterator it(rootPath, QDir::Files | QDir::Hidden | QDir::NoDotAndDotDot,
                      iterFlags);
      QList<QPair<QString, QString>> entries;
      while (it.hasNext()) {
        const QString filePath = it.next();
        const QFileInfo entryInfo = it.fileInfo();
        if (entryInfo.isSymbolicLink())
          continue;
        if (!isSupportedBatchFile(filePath))
          continue;
        entries.append({filePath, rootDir.relativeFilePath(filePath)});
      }
      std::sort(entries.begin(), entries.end(),
                [](const auto &a, const auto &b) {
                  return a.second < b.second;
                });
      for (const auto &[filePath, relPath] : entries)
        results.append(scanSingleFile(filePath, relPath, options));
    } else {
      if (info.isSymbolicLink())
        continue;
      const QString filePath =
          info.exists() ? info.absoluteFilePath() : rawPath;
      const QString fileName =
          info.fileName().isEmpty() ? rawPath : info.fileName();
      results.append(scanSingleFile(filePath, fileName, options));
    }
  }
  return results;
}

QList<MigrationChange> previewMigration(const QList<BatchItem> &items,
                                        const QString &findText,
                                        const QString &replaceText,
                                        Qt::CaseSensitivity cs) {
  QList<MigrationChange> changes;
  if (findText.isEmpty())
    return changes;

  QString needle = findText;
  needle.replace('/', '\\');
  QString replacement = replaceText;
  replacement.replace('/', '\\');

  auto applyReplace = [&](const QString &originalValue,
                          bool &changed) -> QString {
    if (originalValue.isEmpty()) {
      changed = false;
      return originalValue;
    }
    QString normalized = originalValue;
    normalized.replace('/', '\\');
    if (!normalized.contains(needle, cs)) {
      changed = false;
      return originalValue;
    }
    QString replaced = normalized;
    replaced.replace(needle, replacement, cs);
    changed = (replaced != normalized);
    return changed ? replaced : originalValue;
  };

  for (const auto &item : items) {
    if (item.kind != "lnk" || !item.error.isEmpty())
      continue;
    MigrationChange change;
    change.filePath = item.filePath;
    change.relativePath = item.relativePath;
    change.original = item.report.link;
    change.updated = item.report.link;
    change.updated.target =
        applyReplace(change.original.target, change.targetChanged);
    change.updated.workingDir =
        applyReplace(change.original.workingDir, change.workingDirChanged);
    change.updated.icon =
        applyReplace(change.original.icon, change.iconChanged);
    if (change.anyChange())
      changes.append(std::move(change));
  }
  return changes;
}

MigrationResult applyMigration(const QList<MigrationChange> &changes,
                               const QString &outputDir) {
  MigrationResult result;
  result.totalScanned = static_cast<int>(changes.size());

  for (const auto &change : changes) {
    if (!change.anyChange())
      continue;
    result.matched++;
    result.changes.append(change);

    QByteArray bytes;
    try {
      bytes = generate(change.updated);
    } catch (const std::exception &e) {
      result.errors.append(
          QString("%1: %2").arg(change.filePath, QString::fromUtf8(e.what())));
      continue;
    }

    QString destPath;
    if (outputDir.isEmpty()) {
      destPath = change.filePath;
    } else {
      QString rel = QDir::cleanPath(change.relativePath);
      if (rel.isEmpty() || rel == "." || QDir::isAbsolutePath(rel) ||
          rel.startsWith("..") || rel.contains("/../")) {
        rel = QFileInfo(change.filePath).fileName();
      }
      destPath = QDir(outputDir).filePath(rel);
      const QString parentDir = QFileInfo(destPath).absolutePath();
      if (!QDir().mkpath(parentDir)) {
        result.errors.append(
            QString("%1: Cannot create output directory.").arg(destPath));
        continue;
      }
    }

    QSaveFile output(destPath);
    if (!output.open(QIODevice::WriteOnly) ||
        output.write(bytes) != bytes.size() || !output.commit()) {
      result.errors.append(
          QString("%1: %2").arg(destPath, output.errorString()));
      continue;
    }
    result.written++;
  }

  return result;
}

} // namespace lnk
