#include "icons.h"
#include "block.h"
#include <QBuffer>
#include <QFile>
#include <QImageReader>
#include <QPair>
#include <QStringList>
#include <QtEndian>
#include <algorithm>
#include <cstring>

namespace lnk {
namespace {
using detail::Block;
using detail::require;

constexpr int kMaxIconGroups = 1024;
constexpr qint64 kMaxIconSourceBytes = 256LL * 1024 * 1024;
constexpr qsizetype kMaxReconstructedIcoBytes = 16 * 1024 * 1024;

struct IcoDirEntry {
  int width = 0;
  int height = 0;
  int bitCount = 0;
};

struct PeGroupEntry {
  qint32 index = 0;
  quint32 resourceId = 0;
  quint32 languagesOffset = 0;
};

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
      const quint32 rawKey = entries.number(i * 8);
      if (!byIndex && (rawKey & 0x80000000u))
        continue;
      if ((byIndex ? qint64(i) : qint64(rawKey)) != key)
        continue;
      auto entry = entries.number(i * 8 + 4);
      require(bool(entry & 0x80000000u) == child,
              "Unexpected resource hierarchy.");
      return entry & 0x7fffffffu;
    }
    throw std::invalid_argument("Icon group or resource not found.");
  }

  Block resource(int type, qint64 key, bool byIndex = false) const {
    auto types = find(0, type, false, true);
    auto languages = find(types, key, byIndex, true);
    auto data = find(languages, 0, true, false);
    return mapped(root.number(data), root.number(data + 4));
  }

  QByteArray buildIco(Block group) const {
    auto count = group.word(4);
    require(group.word(2) == 1 && count > 0 && count <= 256,
            "Invalid icon group.");
    QByteArray out = group.sub(0, 6).bytes.toByteArray();
    out.resize(6 + 16 * count, 0);
    for (int i = 0; i < count; i++) {
      auto entry = group.sub(6 + i * 14, 14);
      auto image = resource(3, entry.word(12));
      require(image.size() > 0 &&
                  image.size() <= kMaxReconstructedIcoBytes - out.size(),
              "Icon too large.");
      auto dest = out.data() + 6 + i * 16;
      std::memcpy(dest, entry.bytes.data(), 8);
      qToLittleEndian<quint32>(image.size(), dest + 8);
      qToLittleEndian<quint32>(out.size(), dest + 12);
      out.append(image.bytes);
    }
    return out;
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
    auto group =
        resource(14, index < 0 ? -qint64(index) : qint64(index), index >= 0);
    return buildIco(group);
  }

  QList<PeGroupEntry> iconGroups() const {
    auto types = find(0, 14, false, true);
    const int total =
        int(root.word(types + 12)) + int(root.word(types + 14));
    const int limit = qMin(total, kMaxIconGroups);
    auto entries = root.sub(types + 16, limit * 8);
    QList<PeGroupEntry> groups;
    groups.reserve(limit);
    for (int i = 0; i < limit; ++i) {
      const quint32 rawId = entries.number(i * 8);
      const quint32 rawOff = entries.number(i * 8 + 4);
      if (!(rawOff & 0x80000000u))
        continue;
      const quint32 resourceId = (rawId & 0x80000000u) ? 0u : rawId;
      groups.append({qint32(i), resourceId, rawOff & 0x7fffffffu});
    }
    return groups;
  }

  QByteArray iconByLanguages(quint32 languagesOffset) const {
    auto data = find(languagesOffset, 0, true, false);
    auto group = mapped(root.number(data), root.number(data + 4));
    return buildIco(group);
  }
};

QByteArray readSourceBytes(const QString &fileName) {
  QFile file(fileName);
  require(file.open(QIODevice::ReadOnly), "Cannot open icon source.");
  const auto size = file.size();
  require(size > 0 && size <= kMaxIconSourceBytes,
          "Icon source exceeds 256 MiB or is empty.");
  auto bytes = file.read(size);
  require(bytes.size() == size, "Incomplete icon source.");
  return bytes;
}

QList<IcoDirEntry> parseIcoDirectory(QByteArrayView icoBytes) {
  Block ico{icoBytes};
  const int count = ico.word(4);
  require(ico.number(0) == 0x10000 && count > 0 && count <= 256,
          "Invalid ICO directory.");
  QList<IcoDirEntry> entries;
  entries.reserve(count);
  for (int i = 0; i < count; ++i) {
    auto entry = ico.sub(6 + i * 16, 16);
    const int width = entry.number<quint8>(0);
    const int height = entry.number<quint8>(1);
    const int bitCount = entry.word(6);
    entries.append({width ? width : 256, height ? height : 256, bitCount});
  }
  return entries;
}

int entryRank(const IcoDirEntry &entry) {
  return entry.width * entry.height * 256 + qMin<int>(entry.bitCount, 255);
}

QString formatSizesSummary(const QList<IcoDirEntry> &entries) {
  QList<QPair<int, int>> dims;
  dims.reserve(entries.size());
  for (const auto &entry : entries)
    dims.append({entry.width, entry.height});
  std::sort(dims.begin(), dims.end(),
            [](const QPair<int, int> &a, const QPair<int, int> &b) {
              const qint64 areaA = qint64(a.first) * a.second;
              const qint64 areaB = qint64(b.first) * b.second;
              if (areaA != areaB)
                return areaA < areaB;
              if (a.first != b.first)
                return a.first < b.first;
              return a.second < b.second;
            });
  dims.erase(std::unique(dims.begin(), dims.end()), dims.end());
  QStringList parts;
  parts.reserve(dims.size());
  for (const auto &[w, h] : dims)
    parts.append(QString("%1x%2").arg(w).arg(h));
  return parts.join(", ");
}

QImage decodeBestImage(QByteArray icoBytes, const QList<IcoDirEntry> &entries,
                       bool allowFallback) {
  QList<int> order;
  order.reserve(entries.size());
  for (int i = 0; i < entries.size(); ++i)
    order.append(i);
  std::stable_sort(order.begin(), order.end(), [&](int a, int b) {
    return entryRank(entries[a]) > entryRank(entries[b]);
  });

  if (!allowFallback) {
    const int best = order.first();
    QBuffer buffer(&icoBytes);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer, "ico");
    require(best == 0 || reader.jumpToImage(best), "Cannot select icon frame.");
    auto image = reader.read();
    require(!image.isNull(), "Cannot decode icon image.");
    return image;
  }

  for (int idx : order) {
    QBuffer buffer(&icoBytes);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer, "ico");
    if (idx != 0 && !reader.jumpToImage(idx))
      continue;
    auto image = reader.read();
    if (!image.isNull())
      return image;
  }
  throw std::invalid_argument("Cannot decode icon image.");
}

IconGroupInfo buildGroupInfo(QByteArray icoBytes, qint32 index,
                             quint32 resourceId) {
  const auto entries = parseIcoDirectory(icoBytes);
  IconGroupInfo info;
  info.index = index;
  info.resourceId = resourceId;
  info.frameCount = static_cast<int>(entries.size());
  info.sizesSummary = formatSizesSummary(entries);
  info.preview = decodeBestImage(std::move(icoBytes), entries, true);
  return info;
}
} // namespace

QImage readIcon(const QString &fileName, qint32 index) {
  auto bytes = readSourceBytes(fileName);
  if (bytes.startsWith("MZ"))
    bytes = Resources(Block{bytes}).icon(index);
  const auto entries = parseIcoDirectory(bytes);
  return decodeBestImage(std::move(bytes), entries, false);
}

QList<IconGroupInfo> listIcons(const QString &fileName) {
  auto bytes = readSourceBytes(fileName);
  if (bytes.startsWith("MZ")) {
    Resources resources(Block{bytes});
    const auto groups = resources.iconGroups();
    QList<IconGroupInfo> result;
    result.reserve(groups.size());
    for (const auto &group : groups) {
      try {
        auto icoBytes = resources.iconByLanguages(group.languagesOffset);
        result.append(buildGroupInfo(std::move(icoBytes), group.index,
                                     group.resourceId));
      } catch (const std::invalid_argument &) {
        continue;
      }
    }
    require(!result.isEmpty(), "No valid icon groups found.");
    return result;
  }
  return {buildGroupInfo(std::move(bytes), 0, 0)};
}

QList<IconFrame> readIconFrames(const QString &fileName, qint32 index) {
  auto bytes = readSourceBytes(fileName);
  if (bytes.startsWith("MZ"))
    bytes = Resources(Block{bytes}).icon(index);
  const auto entries = parseIcoDirectory(bytes);
  QBuffer buffer(&bytes);
  buffer.open(QIODevice::ReadOnly);
  QImageReader reader(&buffer, "ico");
  int count = reader.imageCount();
  if (count <= 0)
    count = static_cast<int>(entries.size());

  QList<IconFrame> frames;
  frames.reserve(count);
  for (int i = 0; i < count; ++i) {
    QImage image;
    if (i == 0 || reader.jumpToImage(i))
      image = reader.read();
    if (image.isNull()) {
      QBuffer retryBuffer(&bytes);
      retryBuffer.open(QIODevice::ReadOnly);
      QImageReader retryReader(&retryBuffer, "ico");
      if (i == 0 || retryReader.jumpToImage(i))
        image = retryReader.read();
    }
    if (image.isNull())
      continue;
    IconFrame frame;
    if (i < entries.size()) {
      frame.width = entries[i].width;
      frame.height = entries[i].height;
      frame.bitCount =
          entries[i].bitCount > 0 ? entries[i].bitCount : image.depth();
    } else {
      frame.width = image.width();
      frame.height = image.height();
      frame.bitCount = image.depth();
    }
    frame.image = std::move(image);
    frames.append(std::move(frame));
  }
  require(!frames.isEmpty(), "Cannot decode icon image.");
  return frames;
}

} // namespace lnk
