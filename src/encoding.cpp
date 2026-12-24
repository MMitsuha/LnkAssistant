#include "block.h"
#ifdef Q_OS_WIN
#include <qt_windows.h>
#else
#include <iconv.h>
#endif

namespace lnk::detail {
QString decodeLegacy(QByteArrayView bytes, int codePage) {
  if (bytes.isEmpty())
    return {};
  if (codePage == 65001)
    return QString::fromUtf8(bytes);
  if (codePage == 28591)
    return QString::fromLatin1(bytes);
#ifdef Q_OS_WIN
  QString out(bytes.size(), Qt::Uninitialized);
  int count = MultiByteToWideChar(codePage, 0, bytes.data(), int(bytes.size()),
                                  reinterpret_cast<wchar_t *>(out.data()),
                                  int(out.size()));
  require(count > 0, "Cannot decode this Windows code page.");
  out.truncate(count);
  return out;
#else
  auto name = "CP" + QByteArray::number(codePage);
  QByteArray utf8(bytes.size() * 4, Qt::Uninitialized);
  auto decoder = iconv_open("UTF-8", name.constData());
  require(decoder != (iconv_t)-1, "This code page is unavailable.");
  auto input = const_cast<char *>(bytes.data());
  char *output = utf8.data();
  size_t remaining = bytes.size(), available = utf8.size();
  while (remaining) {
    if (iconv(decoder, &input, &remaining, &output, &available) != size_t(-1))
      break;
    if (available < 3 || !remaining)
      break;
    // Preserve the rest of the field after an invalid byte.
    *output++ = char(0xef);
    *output++ = char(0xbf);
    *output++ = char(0xbd);
    available -= 3;
    ++input;
    --remaining;
  }
  iconv_close(decoder);
  return QString::fromUtf8(utf8.constData(), utf8.size() - available);
#endif
}
} // namespace lnk::detail
