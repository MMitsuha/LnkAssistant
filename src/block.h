#pragma once
#include "lnk.h"
#include <QUuid>
#include <QtEndian>

namespace lnk::detail {
QString decodeLegacy(QByteArrayView bytes, int codePage);
inline void
require(bool ok,
        const char *message = "Truncated or invalid shortcut structure.") {
  if (!ok)
    throw std::invalid_argument(message);
}

struct Block {
  QByteArrayView bytes;
  int codePage = 1252;
  qsizetype size() const { return bytes.size(); }

  Block sub(qsizetype pos, qsizetype count) const {
    require(pos >= 0 && count >= 0 && pos <= size() && count <= size() - pos);
    return {bytes.sliced(pos, count), codePage};
  }

  template <class T = quint32> T number(qsizetype pos) const {
    return qFromLittleEndian<T>(sub(pos, sizeof(T)).bytes.data());
  }
  quint16 word(qsizetype pos) const { return number<quint16>(pos); }

  QUuid guid(int pos) const {
    auto tail = sub(pos + 8, 8).bytes;
    return QUuid(number(pos), word(pos + 4), word(pos + 6), tail[0], tail[1],
                 tail[2], tail[3], tail[4], tail[5], tail[6], tail[7]);
  }

  QString text(bool wide) const {
    if (!wide)
      return decodeLegacy(bytes, codePage);
    QString value;
    value.reserve(size() / 2);
    for (qsizetype i = 0; i < size(); i += 2)
      value += QChar(word(i));
    return value;
  }

  QString terminated(qsizetype pos, bool wide = false,
                     qsizetype *next = nullptr) const {
    const int step = wide ? 2 : 1;
    qsizetype end = pos;
    while (wide ? word(end) : number<quint8>(end)) {
      require(end - pos < 1024 * 1024, "Excessively long shortcut string.");
      end += step;
    }
    if (next)
      *next = end + step;
    return sub(pos, end - pos).text(wide);
  }

  QString path(int field, int unicodeField, quint32 minimum) const {
    const auto offset = unicodeField ? number(unicodeField) : 0;
    const auto start = offset ? offset : number(field);
    require(start >= minimum);
    return terminated(start, offset != 0);
  }
};

void readProperties(Block store, Section &section);
} // namespace lnk::detail
