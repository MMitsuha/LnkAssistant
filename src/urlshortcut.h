#pragma once

#include "lnk.h"
#include "security.h"
#include <QMap>

namespace lnk {

struct UrlShortcut {
  QString url;
  QString iconFile;
  qint32 iconIndex = 0;
  QString workingDir;
  quint16 hotKey = 0;
  QString modified;
  QMap<QString, QString> extraFields;
  QString fileSha256;
  qsizetype fileSize = 0;
};

bool isUrlFile(const QString &path);
UrlShortcut parseUrl(QByteArrayView data);
QByteArray generateUrl(const UrlShortcut &shortcut);
Report urlToReport(const UrlShortcut &shortcut);
AuditReport auditUrl(const UrlShortcut &shortcut, const QString &fileName = {});

} // namespace lnk
