#pragma once
#include <QImage>
namespace lnk {
// A nonnegative index selects an icon group, a negative one names its ID.
QImage readIcon(const QString &fileName, qint32 index);
} // namespace lnk
