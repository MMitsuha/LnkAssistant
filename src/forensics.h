#pragma once

#include <QByteArrayView>
#include <QString>
#include <QUuid>

namespace lnk {

struct UuidV1Info {
  bool isV1 = false;
  QString macAddress;
  bool multicastOrLocal = false;
  QString timestampUtc;
  quint16 clockSequence = 0;
};

UuidV1Info decodeUuidV1(const QUuid &id);
QString decodeDosDateTime(quint16 dosDate, quint16 dosTime);
QString formatMftReference(quint64 raw);
QString csidlName(quint32 id);
QString networkProviderName(quint32 id);
QString detectOverlayMagic(QByteArrayView bytes);
QString sha256Hex(QByteArrayView bytes);
QString consoleColorsSummary(quint16 attrs);

} // namespace lnk
