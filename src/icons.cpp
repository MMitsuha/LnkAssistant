#include "icons.h"
#include "block.h"
#include <QBuffer>
#include <QFile>
#include <QImageReader>

namespace lnk {
namespace {
using detail::Block;
using detail::require;

class Resources {
  Block file, sections, root;

  Block mapped(quint32 address, quint32 size) const {
    for (qsizetype p = 0; p < sections.size(); p += 40) {
      auto base = sections.number(p + 12);
      auto length = sections.number(p + 16);
      if (address < base || address - base >= length)
        continue;
      require(size <= length - (address - base), "Incomplete icon resource.");
      return file.sub(qsizetype(sections.number(p + 20)) + (address - base),
                      size);
    }
    throw std::invalid_argument("Cannot locate image resource.");
  }

  quint32 find(quint32 directory, qint64 key, bool byIndex, bool child) const {
    int count = root.word(directory + 12) + root.word(directory + 14);
    auto entries = root.sub(directory + 16, count * 8);
    for (int i = 0; i < count; i++) {
      if ((byIndex ? qint64(i) : qint64(entries.number(i * 8))) != key)
        continue;
      auto entry = entries.number(i * 8 + 4);
      require(bool(entry & 0x80000000) == child,
              "Unexpected resource hierarchy.");
      return entry & 0x7fffffff;
    }
    throw std::invalid_argument("Icon group or resource not found.");
  }

  Block resource(int type, qint64 key, bool byIndex = false) const {
    auto types = find(0, type, false, true);
    auto languages = find(types, key, byIndex, true);
    auto data = find(languages, 0, true, false);
    return mapped(root.number(data), root.number(data + 4));
  }

public:
  explicit Resources(Block input) : file(input) {
    auto pe = file.number(60);
    require(file.number(pe) == 0x4550, "Invalid executable header.");
    auto header = file.sub(qsizetype(pe) + 24, file.word(pe + 20));
    auto magic = header.word(0);
    require(magic == 0x10b || magic == 0x20b, "Unsupported executable format.");
    int table = magic == 0x10b ? 96 : 112;
    require(header.number(table - 4) > 2, "No resource table.");
    auto count = file.word(pe + 6);
    require(count <= 96, "Invalid section count.");
    sections = file.sub(pe + 24 + header.size(), count * 40);
    root = mapped(header.number(table + 16), header.number(table + 20));
  }

  QByteArray icon(qint32 index) const {
    auto group = resource(14, index < 0 ? -qint64(index) : index, index >= 0);
    auto count = group.word(4);
    require(group.word(2) == 1 && count > 0 && count <= 256,
            "Invalid icon group.");
    QByteArray out = group.sub(0, 6).bytes.toByteArray();
    out.resize(6 + 16 * count, 0);
    for (int i = 0; i < count; i++) {
      auto entry = group.sub(6 + i * 14, 14);
      auto image = resource(3, entry.word(12));
      require(image.size() > 0 && image.size() <= 16 * 1024 * 1024 - out.size(),
              "Icon too large.");
      auto dest = out.data() + 6 + i * 16;
      memcpy(dest, entry.bytes.data(), 8);
      qToLittleEndian<quint32>(image.size(), dest + 8);
      qToLittleEndian<quint32>(out.size(), dest + 12);
      out.append(image.bytes);
    }
    return out;
  }
};
} // namespace

QImage readIcon(const QString &fileName, qint32 index) {
  QFile file(fileName);
  require(file.open(QIODevice::ReadOnly), "Cannot open icon source.");
  const auto size = file.size();
  require(size > 0 && size <= 256 * 1024 * 1024,
          "Icon source exceeds 256 MiB or is empty.");
  auto bytes = file.read(size);
  require(bytes.size() == size, "Incomplete icon source.");
  if (bytes.startsWith("MZ"))
    bytes = Resources(Block{bytes}).icon(index);
  Block ico{bytes};
  require(ico.number(0) == 0x10000 && ico.word(4) > 0 && ico.word(4) <= 256,
          "Invalid ICO directory.");
  int best = 0, score = -1;
  for (int i = 0; i < ico.word(4); i++) {
    auto entry = ico.sub(6 + i * 16, 16);
    int width = entry.number<quint8>(0), height = entry.number<quint8>(1);
    int rank = (width ? width : 256) * (height ? height : 256) * 256 +
               qMin<int>(entry.word(6), 255);
    if (rank > score) {
      score = rank;
      best = i;
    }
  }
  QBuffer buffer(&bytes);
  buffer.open(QIODevice::ReadOnly);
  QImageReader reader(&buffer, "ico");
  require(best == 0 || reader.jumpToImage(best), "Cannot select icon frame.");
  auto image = reader.read();
  require(!image.isNull(), "Cannot decode icon image.");
  return image;
}
} // namespace lnk
