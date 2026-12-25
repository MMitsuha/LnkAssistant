#include "jumplist.h"
#include <QDateTime>
#include <QHash>
#include <QSet>
#include <QTimeZone>
#include <QtEndian>
#include <algorithm>
#include <bit>
#include <cmath>
#include <vector>

namespace lnk {
namespace {

constexpr qsizetype kMaxJumpListEntries = 4096;
constexpr qsizetype kMaxDirEntries = 65536;

constexpr quint32 kMaxRegSect = 0xFFFFFFFAu;
constexpr quint32 kEndOfChain = 0xFFFFFFFEu;
constexpr quint32 kFreeSect = 0xFFFFFFFFu;

const QByteArray kCfbSignature = QByteArray::fromHex("d0cf11e0a1b11ae1");
const QByteArray kCustomFooter = QByteArray::fromHex("abfbbfba");
const QByteArray kShellLinkClsid =
    QByteArray::fromHex("0114020000000000c000000000000046");

template <class T> T readLe(QByteArrayView view, qsizetype offset) {
  if (offset < 0 || offset + qsizetype(sizeof(T)) > view.size())
    throw std::invalid_argument("Truncated Jump List structure.");
  return qFromLittleEndian<T>(view.data() + offset);
}

qsizetype findBytes(QByteArrayView haystack, QByteArrayView needle,
                    qsizetype from = 0) {
  if (needle.isEmpty() || from < 0 || from + needle.size() > haystack.size())
    return -1;
  const char *begin = haystack.data() + from;
  const char *end = haystack.data() + haystack.size();
  const char *found =
      std::search(begin, end, needle.data(), needle.data() + needle.size());
  return found == end ? -1 : static_cast<qsizetype>(found - haystack.data());
}

QString decodeUtf16Le(QByteArrayView bytes) {
  QString out;
  const qsizetype count = bytes.size() / 2;
  out.reserve(count);
  for (qsizetype i = 0; i < count; ++i) {
    const quint16 ch = qFromLittleEndian<quint16>(bytes.data() + i * 2);
    if (ch == 0)
      break;
    out += QChar(ch);
  }
  return out;
}

QString fileTimeToIsoUtc(quint64 fileTime) {
  if (fileTime == 0)
    return {};
  constexpr qint64 kEpochDiffMs = 11644473600000LL;
  const qint64 msecs = static_cast<qint64>(fileTime / 10000ULL) - kEpochDiffMs;
  const QDateTime dt = QDateTime::fromMSecsSinceEpoch(msecs, QTimeZone::UTC);
  return dt.isValid() ? dt.toString(Qt::ISODateWithMs) : QString();
}

QString extractAppId(const QString &fileName) {
  QString base = fileName.trimmed();
  base.replace('/', '\\');
  const qsizetype slash = base.lastIndexOf('\\');
  if (slash >= 0)
    base = base.mid(slash + 1);

  static const QString kAutoSuffix =
      QStringLiteral(".automaticdestinations-ms");
  static const QString kCustomSuffix = QStringLiteral(".customdestinations-ms");

  QString prefix;
  if (base.endsWith(kAutoSuffix, Qt::CaseInsensitive))
    prefix = base.left(base.size() - kAutoSuffix.size());
  else if (base.endsWith(kCustomSuffix, Qt::CaseInsensitive))
    prefix = base.left(base.size() - kCustomSuffix.size());
  else
    return {};

  if (prefix.size() != 16)
    return {};
  for (QChar ch : prefix) {
    const ushort u = ch.unicode();
    const bool hex = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') ||
                     (u >= 'A' && u <= 'F');
    if (!hex)
      return {};
  }
  return prefix.toLower();
}

struct DestListMeta {
  QString streamKey;
  QString hostname;
  QString pathHint;
  QString lastAccessUtc;
  quint32 accessCount = 0;
  qint32 pinStatus = -1;
};

quint32 decodeAccessFloatOrInt(quint32 raw) {
  if (raw == 0)
    return 0;
  // Subnormal bits (exponent == 0) indicate a plain small integer rather than
  // an IEEE-754 float (>= 1.0f has exponent >= 127).
  if ((raw & 0x7F800000u) == 0)
    return raw;
  const float f = std::bit_cast<float>(raw);
  if (std::isfinite(f) && f >= 0.0f && f < 1e9f)
    return static_cast<quint32>(std::lround(f));
  return 0;
}

QHash<QString, DestListMeta> parseDestList(QByteArrayView data,
                                           QStringList &warnings) {
  QHash<QString, DestListMeta> map;
  if (data.size() < 32) {
    warnings << QStringLiteral("DestList stream is truncated (< 32 bytes).");
    return map;
  }

  const quint32 version = readLe<quint32>(data, 0);
  const quint32 totalEntries = readLe<quint32>(data, 4);
  if (version != 1 && version != 3 && version != 4) {
    warnings << QStringLiteral("Unsupported DestList version %1.").arg(version);
    return map;
  }

  const qsizetype limit =
      std::min<qsizetype>(totalEntries, kMaxJumpListEntries);
  qsizetype pos = 32;

  for (qsizetype i = 0; i < limit; ++i) {
    const qsizetype fixedSize = (version == 1) ? 114 : 130;
    if (pos + fixedSize > data.size()) {
      warnings << QStringLiteral("DestList ended early at entry %1 of %2.")
                      .arg(i)
                      .arg(totalEntries);
      break;
    }

    const QByteArrayView entry = data.sliced(pos, fixedSize);

    // 0x48..0x57: 16-byte ASCII NetBIOS hostname
    QByteArrayView hostSlice = entry.sliced(0x48, 16);
    qsizetype hostLen = 0;
    while (hostLen < hostSlice.size() && hostSlice[hostLen] != '\0')
      ++hostLen;
    const QString hostname =
        QString::fromLatin1(hostSlice.data(), hostLen).trimmed();

    // 0x58..0x5B: Entry ID (4-byte integer matching hex stream name)
    const quint32 entryId = readLe<quint32>(entry, 0x58);
    // 0x60..0x63: Access count float (v1) or score (v3/v4)
    const quint32 accessRawV1 = readLe<quint32>(entry, 0x60);
    // 0x64..0x6B: Last recorded FILETIME
    const quint64 lastAccessFt = readLe<quint64>(entry, 0x64);
    // 0x6C..0x6F: Pin status (-1 = unpinned, >= 0 = pinned position)
    const qint32 pinStatus = readLe<qint32>(entry, 0x6C);

    quint32 accessCount = 0;
    quint16 pathChars = 0;
    if (version == 1) {
      accessCount = decodeAccessFloatOrInt(accessRawV1);
      pathChars = readLe<quint16>(entry, 0x70);
    } else {
      const quint32 accessV3 = readLe<quint32>(entry, 0x74);
      accessCount = accessV3 != 0 ? accessV3 : decodeAccessFloatOrInt(accessRawV1);
      pathChars = readLe<quint16>(entry, 0x80);
    }

    const qsizetype pathStart = pos + fixedSize;
    const qsizetype pathBytes = static_cast<qsizetype>(pathChars) * 2;
    if (pathBytes < 0 || pathStart + pathBytes > data.size()) {
      warnings << QStringLiteral("DestList entry %1 has out-of-bounds path length.")
                      .arg(i);
      break;
    }

    const QString pathHint =
        decodeUtf16Le(data.sliced(pathStart, pathBytes)).trimmed();

    DestListMeta meta;
    meta.streamKey = QString::number(entryId, 16).toLower();
    meta.hostname = hostname;
    meta.pathHint = pathHint;
    meta.lastAccessUtc = fileTimeToIsoUtc(lastAccessFt);
    meta.accessCount = accessCount;
    meta.pinStatus = pinStatus;
    map.insert(meta.streamKey, std::move(meta));

    pos = pathStart + pathBytes;
    if (version >= 3 && pos + 4 <= data.size())
      pos += 4;
  }

  return map;
}

struct CfbDirEntry {
  QString name;
  quint8 objectType = 0;
  quint32 startSector = kEndOfChain;
  quint64 streamSize = 0;
};

struct CfbArchive {
  QByteArrayView data;
  quint16 majorVersion = 3;
  qsizetype sectorSize = 512;
  qsizetype miniSectorSize = 64;
  quint32 miniStreamCutoff = 4096;
  qsizetype maxStreamBytes = 16 * 1024 * 1024;
  std::vector<quint32> fat;
  std::vector<quint32> miniFat;
  QByteArray miniStream;
  QList<CfbDirEntry> entries;

  QByteArrayView sectorSlice(quint32 sector) const {
    if (sector > kMaxRegSect)
      return {};
    const qsizetype off = (static_cast<qsizetype>(sector) + 1) * sectorSize;
    if (off < 0 || off >= data.size())
      return {};
    return data.sliced(off, std::min(sectorSize, data.size() - off));
  }

  QByteArray readFatChain(quint32 startSector, qsizetype maxBytes,
                          bool exactLimit = true) const {
    if (startSector > kMaxRegSect || maxBytes <= 0)
      return {};
    const qsizetype cap = std::min(maxBytes, maxStreamBytes);
    QByteArray out;
    out.reserve(std::min(cap, data.size()));

    std::vector<bool> visited(fat.size(), false);
    quint32 sec = startSector;
    qsizetype steps = 0;
    const qsizetype maxSteps =
        std::max<qsizetype>(1, (data.size() / sectorSize) + 2);

    while (sec <= kMaxRegSect && out.size() < cap && steps < maxSteps) {
      if (sec < fat.size()) {
        if (visited[sec])
          break;
        visited[sec] = true;
      }
      const QByteArrayView slice = sectorSlice(sec);
      if (slice.isEmpty())
        break;
      const qsizetype take = std::min(slice.size(), cap - out.size());
      out.append(slice.data(), take);
      if (sec >= fat.size())
        break;
      sec = fat[sec];
      ++steps;
    }

    if (exactLimit && out.size() > cap)
      out.truncate(cap);
    return out;
  }

  QByteArray readMiniChain(quint32 startSector, qsizetype size) const {
    if (startSector > kMaxRegSect || size <= 0 || miniStream.isEmpty())
      return {};
    const qsizetype cap = std::min(size, maxStreamBytes);
    QByteArray out;
    out.reserve(cap);

    std::vector<bool> visited(miniFat.size(), false);
    quint32 sec = startSector;
    qsizetype steps = 0;
    const qsizetype maxSteps =
        std::max<qsizetype>(1, (miniStream.size() / miniSectorSize) + 2);

    while (sec <= kMaxRegSect && out.size() < cap && steps < maxSteps) {
      if (sec < miniFat.size()) {
        if (visited[sec])
          break;
        visited[sec] = true;
      }
      const qsizetype off = static_cast<qsizetype>(sec) * miniSectorSize;
      if (off < 0 || off >= miniStream.size())
        break;
      const qsizetype avail = std::min(miniSectorSize, miniStream.size() - off);
      const qsizetype take = std::min(avail, cap - out.size());
      out.append(miniStream.constData() + off, take);
      if (sec >= miniFat.size())
        break;
      sec = miniFat[sec];
      ++steps;
    }
    return out;
  }

  QByteArray readStream(const CfbDirEntry &entry) const {
    if (entry.streamSize == 0 || entry.startSector > kMaxRegSect)
      return {};
    const qsizetype size = static_cast<qsizetype>(
        std::min<quint64>(entry.streamSize, static_cast<quint64>(maxStreamBytes)));
    if (entry.streamSize < miniStreamCutoff)
      return readMiniChain(entry.startSector, size);
    return readFatChain(entry.startSector, size, true);
  }
};

CfbArchive parseCfb(QByteArrayView data, qsizetype maxStreamBytes,
                    QStringList &warnings) {
  if (data.size() < 512 || !data.startsWith(kCfbSignature))
    throw std::invalid_argument("Invalid OLE Compound File header.");

  CfbArchive cfb;
  cfb.data = data;
  cfb.maxStreamBytes = maxStreamBytes;
  cfb.majorVersion = readLe<quint16>(data, 0x1A);
  const quint16 byteOrder = readLe<quint16>(data, 0x1C);
  const quint16 sectorShift = readLe<quint16>(data, 0x1E);
  const quint16 miniSectorShift = readLe<quint16>(data, 0x20);

  if (byteOrder != 0xFFFEu)
    throw std::invalid_argument("Unsupported CFB byte order.");
  if (cfb.majorVersion == 3 && sectorShift == 9) {
    cfb.sectorSize = 512;
  } else if (cfb.majorVersion == 4 && sectorShift == 12) {
    cfb.sectorSize = 4096;
    if (data.size() < 4096)
      throw std::invalid_argument("Truncated CFB v4 header.");
  } else {
    throw std::invalid_argument("Unsupported CFB version or sector size.");
  }
  if (miniSectorShift != 6)
    throw std::invalid_argument("Unsupported CFB mini-sector size.");
  cfb.miniSectorSize = 64;

  const quint32 numFatSectors = readLe<quint32>(data, 0x2C);
  const quint32 firstDirSector = readLe<quint32>(data, 0x30);
  cfb.miniStreamCutoff = readLe<quint32>(data, 0x38);
  const quint32 firstMiniFatSector = readLe<quint32>(data, 0x3C);
  const quint32 numMiniFatSectors = readLe<quint32>(data, 0x40);
  const quint32 firstDifatSector = readLe<quint32>(data, 0x44);
  const quint32 numDifatSectors = readLe<quint32>(data, 0x48);

  if (cfb.miniStreamCutoff == 0)
    cfb.miniStreamCutoff = 4096;
  if (firstDirSector > kMaxRegSect)
    throw std::invalid_argument("CFB has no valid directory sector.");

  const qsizetype totalFileSectors =
      std::max<qsizetype>(0, (data.size() - cfb.sectorSize + cfb.sectorSize - 1) /
                                 cfb.sectorSize);
  const qsizetype maxFatSectors = std::min<qsizetype>(
      numFatSectors > 0 ? numFatSectors : totalFileSectors,
      totalFileSectors + 1);

  // 1. Collect FAT sector locations from header DIFAT (109 entries) + chained DIFAT sectors.
  std::vector<quint32> fatSectorIds;
  fatSectorIds.reserve(std::min<qsizetype>(maxFatSectors, 1024));
  for (int i = 0; i < 109 && static_cast<qsizetype>(fatSectorIds.size()) < maxFatSectors; ++i) {
    const quint32 sec = readLe<quint32>(data, 0x4C + i * 4);
    if (sec == kFreeSect || sec == kEndOfChain)
      continue;
    if (sec <= kMaxRegSect)
      fatSectorIds.push_back(sec);
  }

  if (numDifatSectors > 0 && firstDifatSector <= kMaxRegSect &&
      static_cast<qsizetype>(fatSectorIds.size()) < maxFatSectors) {
    const qsizetype entriesPerDifat = (cfb.sectorSize / 4) - 1;
    quint32 difatSec = firstDifatSector;
    QSet<quint32> seenDifat;
    const quint32 difatLimit = std::min<quint32>(
        numDifatSectors, static_cast<quint32>(totalFileSectors + 1));

    for (quint32 step = 0;
         step < difatLimit && difatSec <= kMaxRegSect &&
         static_cast<qsizetype>(fatSectorIds.size()) < maxFatSectors;
         ++step) {
      if (seenDifat.contains(difatSec)) {
        warnings << QStringLiteral("Detected cycle in CFB DIFAT chain.");
        break;
      }
      seenDifat.insert(difatSec);
      const QByteArrayView slice = cfb.sectorSlice(difatSec);
      if (slice.size() < cfb.sectorSize)
        break;
      for (qsizetype j = 0;
           j < entriesPerDifat &&
           static_cast<qsizetype>(fatSectorIds.size()) < maxFatSectors;
           ++j) {
        const quint32 sec = readLe<quint32>(slice, j * 4);
        if (sec <= kMaxRegSect)
          fatSectorIds.push_back(sec);
      }
      difatSec = readLe<quint32>(slice, entriesPerDifat * 4);
    }
  }

  if (fatSectorIds.empty())
    throw std::invalid_argument("CFB contains no FAT sectors.");

  // 2. Build FAT table.
  const qsizetype entriesPerFat = cfb.sectorSize / 4;
  cfb.fat.reserve(fatSectorIds.size() * static_cast<size_t>(entriesPerFat));
  for (quint32 sec : fatSectorIds) {
    const QByteArrayView slice = cfb.sectorSlice(sec);
    const qsizetype availEntries = slice.size() / 4;
    for (qsizetype j = 0; j < availEntries; ++j)
      cfb.fat.push_back(readLe<quint32>(slice, j * 4));
    for (qsizetype j = availEntries; j < entriesPerFat; ++j)
      cfb.fat.push_back(kFreeSect);
  }

  // 3. Build MiniFAT table if present.
  if (firstMiniFatSector <= kMaxRegSect && numMiniFatSectors > 0) {
    const qsizetype miniFatMaxBytes = std::min<qsizetype>(
        static_cast<qsizetype>(numMiniFatSectors) * cfb.sectorSize,
        data.size());
    const QByteArray miniFatBytes =
        cfb.readFatChain(firstMiniFatSector, miniFatMaxBytes, false);
    const qsizetype count = miniFatBytes.size() / 4;
    cfb.miniFat.reserve(static_cast<size_t>(count));
    for (qsizetype i = 0; i < count; ++i) {
      cfb.miniFat.push_back(
          qFromLittleEndian<quint32>(miniFatBytes.constData() + i * 4));
    }
  }

  // 4. Read Directory stream.
  const QByteArray dirBytes =
      cfb.readFatChain(firstDirSector, data.size(), false);
  const qsizetype dirCount =
      std::min<qsizetype>(dirBytes.size() / 128, kMaxDirEntries);
  if (dirCount <= 0)
    throw std::invalid_argument("CFB directory stream is empty.");

  const QByteArrayView dirView(dirBytes);
  qsizetype rootIndex = -1;
  for (qsizetype i = 0; i < dirCount; ++i) {
    const QByteArrayView slot = dirView.sliced(i * 128, 128);
    const quint8 objType = readLe<quint8>(slot, 0x42);
    if (objType == 0)
      continue;
    const quint16 nameBytes = readLe<quint16>(slot, 0x40);
    const qsizetype clampedNameBytes =
        (nameBytes >= 2 && nameBytes <= 64) ? (nameBytes & ~1) : 64;
    CfbDirEntry entry;
    entry.name = decodeUtf16Le(slot.sliced(0, clampedNameBytes));
    entry.objectType = objType;
    entry.startSector = readLe<quint32>(slot, 0x74);
    entry.streamSize = (cfb.majorVersion == 3)
                           ? static_cast<quint64>(readLe<quint32>(slot, 0x78))
                           : readLe<quint64>(slot, 0x78);
    if (objType == 5 && rootIndex < 0)
      rootIndex = cfb.entries.size();
    cfb.entries.append(std::move(entry));
  }

  // 5. Load Root Entry mini-stream container.
  if (rootIndex >= 0) {
    const CfbDirEntry &root = cfb.entries[rootIndex];
    if (root.streamSize > 0 && root.startSector <= kMaxRegSect) {
      const qsizetype miniContainerCap = static_cast<qsizetype>(
          std::min<quint64>(root.streamSize, static_cast<quint64>(data.size())));
      cfb.miniStream =
          cfb.readFatChain(root.startSector, miniContainerCap, true);
    }
  } else {
    warnings << QStringLiteral("CFB directory has no Root Storage entry.");
  }

  return cfb;
}

// Computes exact serialized byte length of a Shell Link (including 4-byte
// TerminalBlock), or returns -1 if the structure is malformed or truncated.
qsizetype measureLnkLength(QByteArrayView view) {
  if (view.size() < 76 || !view.startsWith(lnk::signature))
    return -1;

  const quint32 flags = qFromLittleEndian<quint32>(view.data() + 20);
  const bool wide = (flags & 0x80u) != 0;
  qsizetype pos = 76;

  if (flags & 0x01u) {
    if (pos + 2 > view.size())
      return -1;
    const quint16 idListSize = qFromLittleEndian<quint16>(view.data() + pos);
    pos += 2 + static_cast<qsizetype>(idListSize);
    if (pos > view.size())
      return -1;
  }

  if (flags & 0x02u) {
    if (pos + 4 > view.size())
      return -1;
    const quint32 linkInfoSize = qFromLittleEndian<quint32>(view.data() + pos);
    if (linkInfoSize < 4 || pos + static_cast<qsizetype>(linkInfoSize) > view.size())
      return -1;
    pos += static_cast<qsizetype>(linkInfoSize);
  }

  for (quint32 bit : {0x04u, 0x08u, 0x10u, 0x20u, 0x40u}) {
    if (flags & bit) {
      if (pos + 2 > view.size())
        return -1;
      const quint16 chars = qFromLittleEndian<quint16>(view.data() + pos);
      const qsizetype bytes = static_cast<qsizetype>(chars) * (wide ? 2 : 1);
      pos += 2 + bytes;
      if (pos > view.size())
        return -1;
    }
  }

  int extraBlocks = 0;
  while (pos + 4 <= view.size()) {
    const quint32 blockSize = qFromLittleEndian<quint32>(view.data() + pos);
    if (blockSize < 4) {
      pos += 4;
      return pos;
    }
    if (blockSize < 8 || pos + static_cast<qsizetype>(blockSize) > view.size() ||
        ++extraBlocks > 4096) {
      return -1;
    }
    pos += static_cast<qsizetype>(blockSize);
  }
  return -1;
}

struct CategoryRange {
  qsizetype start = 0;
  qsizetype end = 0;
  QString name;
};

// Best-effort extraction of category labels from CustomDestinations-ms headers.
QList<CategoryRange> scanCustomCategories(QByteArrayView data) {
  QList<CategoryRange> ranges;
  if (data.size() < 12)
    return ranges;
  const quint32 categoryCount = qFromLittleEndian<quint32>(data.data() + 4);
  if (categoryCount == 0 || categoryCount > 512)
    return ranges;

  qsizetype pos = 12;
  for (quint32 catIdx = 0; catIdx < categoryCount && pos + 4 <= data.size();
       ++catIdx) {
    const quint32 catType = qFromLittleEndian<quint32>(data.data() + pos);
    const qsizetype catStart = pos;
    pos += 4;

    QString catName;
    if (catType == 0) {
      // Custom category: u16 titleLen + UTF-16LE title + u32 itemCount + items
      if (pos + 2 > data.size())
        break;
      const quint16 titleLen = qFromLittleEndian<quint16>(data.data() + pos);
      pos += 2;
      const qsizetype titleBytes = static_cast<qsizetype>(titleLen) * 2;
      if (pos + titleBytes > data.size())
        break;
      const QString title = decodeUtf16Le(data.sliced(pos, titleBytes)).trimmed();
      catName = title.isEmpty() ? QStringLiteral("Custom") : title;
      pos += titleBytes;
    } else if (catType == 1) {
      // Known category: u32 knownId + footer
      if (pos + 4 > data.size())
        break;
      const quint32 knownId = qFromLittleEndian<quint32>(data.data() + pos);
      pos += 4;
      catName = (knownId == 1)   ? QStringLiteral("Frequent")
                : (knownId == 2) ? QStringLiteral("Recent")
                                 : QStringLiteral("Known");
    } else if (catType == 2) {
      catName = QStringLiteral("Tasks");
    } else {
      break;
    }

    const qsizetype footerPos = findBytes(data, kCustomFooter, pos);
    if (footerPos < 0) {
      ranges.append({catStart, data.size(), catName});
      break;
    }
    ranges.append({catStart, footerPos, catName});
    pos = footerPos + kCustomFooter.size();
  }
  return ranges;
}

QString categoryForOffset(const QList<CategoryRange> &ranges, qsizetype offset) {
  for (const auto &r : ranges) {
    if (offset >= r.start && offset < r.end)
      return r.name;
  }
  return QStringLiteral("Custom");
}

JumpListReport parseAutomaticDestinations(QByteArrayView data,
                                          const QString &fileName,
                                          ParseOptions options,
                                          qsizetype maxBytes) {
  JumpListReport report;
  report.format = QStringLiteral("AutomaticDestinations");
  report.appId = extractAppId(fileName);

  CfbArchive cfb = parseCfb(data, maxBytes, report.warnings);

  // Locate and parse DestList stream first (if present).
  QHash<QString, DestListMeta> destMeta;
  for (const auto &entry : cfb.entries) {
    if (entry.objectType == 2 &&
        entry.name.compare(QStringLiteral("DestList"), Qt::CaseInsensitive) == 0) {
      const QByteArray destBytes = cfb.readStream(entry);
      destMeta = parseDestList(destBytes, report.warnings);
      break;
    }
  }

  for (const auto &dirEntry : cfb.entries) {
    if (dirEntry.objectType != 2)
      continue;
    if (dirEntry.name.compare(QStringLiteral("DestList"), Qt::CaseInsensitive) == 0)
      continue;

    const QByteArray streamBytes = cfb.readStream(dirEntry);
    if (streamBytes.size() < lnk::signature.size() ||
        !QByteArrayView(streamBytes).startsWith(lnk::signature)) {
      continue;
    }

    if (report.entries.size() >= kMaxJumpListEntries) {
      report.warnings << QStringLiteral(
                             "Reached Jump List entry cap (%1); remaining "
                             "streams skipped.")
                             .arg(kMaxJumpListEntries);
      break;
    }

    JumpListEntry jlEntry;
    jlEntry.streamName = dirEntry.name;
    jlEntry.lnkBytes = streamBytes;

    // Match DestList metadata by lowercase hex stream name (or parsed hex ID).
    const QString key = dirEntry.name.trimmed().toLower();
    auto metaIt = destMeta.constFind(key);
    if (metaIt == destMeta.cend()) {
      bool ok = false;
      const quint64 parsedId = key.toULongLong(&ok, 16);
      if (ok)
        metaIt = destMeta.constFind(QString::number(parsedId, 16).toLower());
    }

    if (metaIt != destMeta.cend()) {
      const DestListMeta &m = metaIt.value();
      jlEntry.hostname = m.hostname;
      jlEntry.pathHint = m.pathHint;
      jlEntry.accessCount = m.accessCount;
      jlEntry.lastAccessUtc = m.lastAccessUtc;
      jlEntry.pinStatus = m.pinStatus;
      jlEntry.category = (m.pinStatus >= 0) ? QStringLiteral("Pinned")
                                            : QStringLiteral("Recent");
    } else {
      jlEntry.category = QStringLiteral("Unlisted");
    }

    try {
      jlEntry.report = lnk::parse(streamBytes, options);
    } catch (const std::exception &ex) {
      jlEntry.error = QString::fromUtf8(ex.what());
    }

    report.entries.append(std::move(jlEntry));
  }

  return report;
}

JumpListReport parseCustomDestinations(QByteArrayView data,
                                       const QString &fileName,
                                       ParseOptions options) {
  JumpListReport report;
  report.format = QStringLiteral("CustomDestinations");
  report.appId = extractAppId(fileName);

  const QList<CategoryRange> categories = scanCustomCategories(data);

  qsizetype pos = 4;
  qsizetype entryIndex = 0;

  while (pos < data.size()) {
    const qsizetype sigPos = findBytes(data, lnk::signature, pos);
    if (sigPos < 0)
      break;

    if (report.entries.size() >= kMaxJumpListEntries) {
      report.warnings << QStringLiteral(
                             "Reached Jump List entry cap (%1); remaining "
                             "entries skipped.")
                             .arg(kMaxJumpListEntries);
      break;
    }

    ++entryIndex;
    const QByteArrayView tail = data.sliced(sigPos);
    qsizetype sliceLen = measureLnkLength(tail);

    if (sliceLen <= 0) {
      // Fallback boundary: earlier of next footer marker or next LNK signature
      // (stripping preceding 16-byte IShellLink CLSID if present).
      qsizetype endPos = data.size();
      const qsizetype nextFooter =
          findBytes(data, kCustomFooter, sigPos + lnk::signature.size());
      if (nextFooter >= 0 && nextFooter < endPos)
        endPos = nextFooter;
      const qsizetype nextSig =
          findBytes(data, lnk::signature, sigPos + lnk::signature.size());
      if (nextSig >= 0 && nextSig < endPos) {
        endPos = nextSig;
        if (endPos - sigPos >= 16 &&
            data.sliced(endPos - 16, 16) == QByteArrayView(kShellLinkClsid)) {
          endPos -= 16;
        }
      }
      sliceLen = endPos - sigPos;
    }

    const QByteArrayView entryView = data.sliced(sigPos, sliceLen);

    JumpListEntry jlEntry;
    jlEntry.streamName = QStringLiteral("entry-%1").arg(entryIndex);
    jlEntry.category = categoryForOffset(categories, sigPos);
    jlEntry.lnkBytes = entryView.toByteArray();

    try {
      jlEntry.report = lnk::parse(entryView, options);
    } catch (const std::exception &ex) {
      jlEntry.error = QString::fromUtf8(ex.what());
    }

    report.entries.append(std::move(jlEntry));
    pos = sigPos + std::max<qsizetype>(sliceLen, lnk::signature.size());
  }

  return report;
}

} // namespace

bool isJumpListFile(const QString &path) {
  return path.endsWith(QStringLiteral(".automaticdestinations-ms"),
                       Qt::CaseInsensitive) ||
         path.endsWith(QStringLiteral(".customdestinations-ms"),
                       Qt::CaseInsensitive);
}

bool looksLikeJumpList(QByteArrayView data) {
  if (data.size() >= 8 && data.startsWith(kCfbSignature))
    return true;
  if (data.size() >= 24 && qFromLittleEndian<quint32>(data.data()) == 2 &&
      findBytes(data, lnk::signature, 4) >= 0) {
    return true;
  }
  return false;
}

JumpListReport parseJumpList(QByteArrayView data, const QString &fileName,
                             ParseOptions options) {
  if (options.maxMiB <= 0 || options.maxMiB > 256)
    throw std::invalid_argument("Invalid Jump List size limit.");
  const qsizetype maxBytes =
      static_cast<qsizetype>(options.maxMiB) * 1024 * 1024;
  if (data.isEmpty() || data.size() > maxBytes)
    throw std::invalid_argument("Jump List is empty or exceeds the size limit.");

  if (data.size() >= 8 && data.startsWith(kCfbSignature))
    return parseAutomaticDestinations(data, fileName, options, maxBytes);

  if (data.size() >= 12 && qFromLittleEndian<quint32>(data.data()) == 2 &&
      (findBytes(data, lnk::signature, 4) >= 0 ||
       fileName.endsWith(QStringLiteral(".customdestinations-ms"),
                         Qt::CaseInsensitive))) {
    return parseCustomDestinations(data, fileName, options);
  }

  throw std::invalid_argument(
      "Input is neither a valid AutomaticDestinations (CFB) nor "
      "CustomDestinations Jump List.");
}

} // namespace lnk
