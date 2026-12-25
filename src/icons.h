#pragma once

#include <QImage>
#include <QList>
#include <QString>

namespace lnk {

struct IconFrame {
  int width = 0;
  int height = 0;
  int bitCount = 0;
  QImage image;
};

struct IconGroupInfo {
  qint32 index = 0;
  quint32 resourceId = 0;
  int frameCount = 0;
  QString sizesSummary;
  QImage preview;
};

// A nonnegative index selects an icon group, a negative one names its ID.
QImage readIcon(const QString &fileName, qint32 index);
QList<IconGroupInfo> listIcons(const QString &fileName);
QList<IconFrame> readIconFrames(const QString &fileName, qint32 index);

} // namespace lnk
