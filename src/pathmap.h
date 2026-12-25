#pragma once

#include <QList>
#include <QString>

namespace lnk {

struct PathRule {
  QString windowsPrefix;
  QString localPrefix;
};

struct MappedPath {
  QString localPath;
  bool matched = false;
  bool exists = false;
  QString ruleUsed;
};

QList<PathRule> loadPathRules();
void savePathRules(const QList<PathRule> &rules);
MappedPath mapWindowsPath(const QString &windowsPath,
                          const QList<PathRule> &rules);
bool revealInFileManager(const QString &localPath);

} // namespace lnk
