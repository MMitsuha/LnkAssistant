#pragma once

#include "lnk.h"

namespace lnk {

struct JumpListEntry {
  QString streamName;
  QString category;
  QString pathHint;
  QString hostname;
  QString lastAccessUtc;
  quint32 accessCount = 0;
  qint32 pinStatus = -1;
  QByteArray lnkBytes;
  Report report;
  QString error;
};

struct JumpListReport {
  QString format;
  QString appId;
  QList<JumpListEntry> entries;
  QStringList warnings;
};

bool isJumpListFile(const QString &path);
bool looksLikeJumpList(QByteArrayView data);
JumpListReport parseJumpList(QByteArrayView data, const QString &fileName = {},
                             ParseOptions options = {});

} // namespace lnk
