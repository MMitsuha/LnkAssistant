#include "pathmap.h"
#include <QDir>
#include <QFileInfo>
#include <QProcess>
#include <QSettings>

namespace lnk {
namespace {

QString expandTilde(QString path) {
  if (path == "~")
    return QDir::homePath();
  if (path.startsWith("~/") || path.startsWith("~\\"))
    return QDir::homePath() + path.mid(1);
  return path;
}

} // namespace

QList<PathRule> loadPathRules() {
  QSettings settings("MMitsuha", "LnkAssistant");
  const int count = settings.beginReadArray("PathMappings");
  QList<PathRule> rules;
  rules.reserve(count);
  for (int i = 0; i < count; ++i) {
    settings.setArrayIndex(i);
    PathRule rule;
    rule.windowsPrefix = settings.value("windowsPrefix").toString();
    rule.localPrefix = settings.value("localPrefix").toString();
    if (!rule.windowsPrefix.isEmpty())
      rules.append(std::move(rule));
  }
  settings.endArray();
  return rules;
}

void savePathRules(const QList<PathRule> &rules) {
  QSettings settings("MMitsuha", "LnkAssistant");
  settings.remove("PathMappings");
  settings.beginWriteArray("PathMappings", static_cast<int>(rules.size()));
  for (int i = 0; i < rules.size(); ++i) {
    settings.setArrayIndex(i);
    settings.setValue("windowsPrefix", rules[i].windowsPrefix);
    settings.setValue("localPrefix", rules[i].localPrefix);
  }
  settings.endArray();
  settings.sync();
}

MappedPath mapWindowsPath(const QString &windowsPath,
                          const QList<PathRule> &rules) {
  MappedPath result;
  QString normInput = windowsPath.trimmed();
  if (normInput.isEmpty())
    return result;
  normInput.replace('/', '\\');

  qsizetype bestLen = -1;
  const PathRule *bestRule = nullptr;
  QString bestRemainder;

  for (const auto &rule : rules) {
    QString normPrefix = rule.windowsPrefix.trimmed();
    if (normPrefix.isEmpty())
      continue;
    normPrefix.replace('/', '\\');

    const qsizetype prefixLen = normPrefix.size();
    bool matches = false;
    QString remainder;
    if (normInput.startsWith(normPrefix, Qt::CaseInsensitive)) {
      if (normInput.size() == prefixLen || normPrefix.endsWith('\\') ||
          normInput[prefixLen] == '\\') {
        matches = true;
        remainder = normInput.mid(prefixLen);
      }
    } else if (normPrefix.endsWith('\\') && prefixLen > 3 &&
               normInput.compare(normPrefix.left(prefixLen - 1),
                                 Qt::CaseInsensitive) == 0) {
      matches = true;
    }

    if (!matches)
      continue;

    if (prefixLen > bestLen) {
      bestLen = prefixLen;
      bestRule = &rule;
      bestRemainder = remainder;
    }
  }

  if (!bestRule)
    return result;

  QString localBase = expandTilde(bestRule->localPrefix.trimmed());
  localBase.replace('\\', '/');
  QString remainder = bestRemainder;
  remainder.replace('\\', '/');

  QString combined;
  if (localBase.isEmpty()) {
    combined = remainder;
  } else if (remainder.isEmpty()) {
    combined = localBase;
  } else if (localBase.endsWith('/') || remainder.startsWith('/')) {
    combined = localBase + remainder;
  } else {
    combined = localBase + '/' + remainder;
  }

  result.localPath = QDir::cleanPath(combined);
  result.matched = true;
  result.exists = QFileInfo::exists(result.localPath);
  result.ruleUsed =
      QString("%1 -> %2").arg(bestRule->windowsPrefix, bestRule->localPrefix);
  return result;
}

bool revealInFileManager(const QString &localPath) {
  const QString trimmed = localPath.trimmed();
  if (trimmed.isEmpty())
    return false;
  const QFileInfo info(trimmed);
  if (!info.exists())
    return false;
  const QString absPath = info.absoluteFilePath();
#if defined(Q_OS_MACOS)
  return QProcess::startDetached("open", {"-R", absPath});
#elif defined(Q_OS_WIN)
  return QProcess::startDetached("explorer.exe",
                                 {"/select,", QDir::toNativeSeparators(absPath)});
#else
  return QProcess::startDetached(
      "xdg-open", {info.isDir() ? absPath : info.absolutePath()});
#endif
}

} // namespace lnk
