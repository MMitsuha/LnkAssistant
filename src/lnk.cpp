#include "lnk.h"
#include "block.h"
#include "forensics.h"
#include "guid.h"
#include <QDateTime>
#include <QRegularExpression>
#include <QTimeZone>
#include <QtEndian>

namespace lnk {
using namespace detail;
namespace {

QString hex(quint32 n) {
  return "0x" + QString::number(n, 16).rightJustified(8, '0');
}

QString joinPath(QString a, const QString &b) {
  if (a.isEmpty() || b.isEmpty())
    return a + b;
  if (a.endsWith('\\') && b.startsWith('\\'))
    a.chop(1);
  else if (!a.endsWith('\\') && !b.startsWith('\\'))
    a += '\\';
  return a + b;
}

QString formatFileTime(quint64 raw) {
  if (raw == 0)
    return {};
  const qint64 msecs = qint64(raw / 10000ULL) - 11644473600000LL;
  const auto dt = QDateTime::fromMSecsSinceEpoch(msecs, QTimeZone::UTC);
  return dt.isValid() ? dt.toString(Qt::ISODateWithMs) : QString{};
}

void collectAnsi(const QByteArray &raw, QList<QByteArray> &samples) {
  if (raw.isEmpty())
    return;
  bool hasHighByte = false;
  for (char c : raw) {
    if (static_cast<unsigned char>(c) >= 0x80u) {
      hasHighByte = true;
      break;
    }
  }
  if (hasHighByte && !samples.contains(raw))
    samples.append(raw);
}

ByteSpan mergeSpan(ByteSpan a, ByteSpan b) {
  if (!a.valid())
    return b;
  if (!b.valid())
    return a;
  const qsizetype start = qMin(a.offset, b.offset);
  const qsizetype end = qMax(a.offset + a.length, b.offset + b.length);
  return {start, end - start};
}

QString readInfo(Block info, Section &s, QList<QByteArray> &ansiSamples) {
  auto h = info.number(4), flags = info.number(8);
  require((h == 28 || h >= 36) && h <= info.size());
  ByteSpan suffixSpan;
  QByteArray suffixAnsi;
  auto suffix =
      info.path(24, h >= 36 ? 32 : 0, h, &suffixSpan, &suffixAnsi);
  collectAnsi(suffixAnsi, ansiSamples);
  QString local, share;
  if (flags & 1) {
    auto offset = info.number(12);
    require(offset >= h);
    auto volume = info.sub(offset, info.number(offset));
    QStringList types = {
        "Unknown", "No root directory", "Removable", "Fixed", "Remote",
        "CD-ROM",  "RAM disk"};
    s.add("Drive type", types.value(volume.number(4), "Unknown"),
          volume.span(4, 4));
    s.add("Serial number", hex(volume.number(8)), volume.span(8, 4));
    bool wide = volume.number(12) == 20;
    ByteSpan labelSpan;
    QByteArray labelAnsi;
    s.add("Volume label",
          volume.path(12, wide ? 16 : 0, wide ? 20 : 16, &labelSpan,
                      &labelAnsi),
          labelSpan);
    collectAnsi(labelAnsi, ansiSamples);

    ByteSpan ansiPathSpan;
    QByteArray ansiPathBytes;
    s.add("Local base path (ANSI)",
          info.path(16, 0, h, &ansiPathSpan, &ansiPathBytes), ansiPathSpan);
    collectAnsi(ansiPathBytes, ansiSamples);

    ByteSpan localSpan;
    QByteArray localAnsi;
    local = info.path(16, h >= 36 ? 28 : 0, h, &localSpan, &localAnsi);
    collectAnsi(localAnsi, ansiSamples);
    s.add("Local base path", local, localSpan);
  }
  if (flags & 2) {
    auto offset = info.number(20);
    require(offset >= h);
    auto net = info.sub(offset, info.number(offset));
    bool wide = net.number(8) > 20;
    ByteSpan shareSpan;
    QByteArray shareAnsi;
    share = net.path(8, wide ? 20 : 0, wide ? 28 : 20, &shareSpan, &shareAnsi);
    collectAnsi(shareAnsi, ansiSamples);
    s.add("Network share", share, shareSpan);
    if (net.number(4) & 1) {
      ByteSpan devSpan;
      QByteArray devAnsi;
      s.add("Device",
            net.path(12, wide ? 24 : 0, wide ? 28 : 20, &devSpan, &devAnsi),
            devSpan);
      collectAnsi(devAnsi, ansiSamples);
    }
    if (net.number(4) & 2)
      s.add("Network provider", networkProviderName(net.number(16)),
            net.span(16, 4));
  }
  s.add("Common suffix", suffix, suffixSpan);
  return joinPath(local.isEmpty() ? share : local, suffix);
}

QString readItems(Block list, Section &s, QList<QByteArray> &ansiSamples) {
  require(list.size() <= 65535, "Oversized target ID list.");
  QString volume, shortPath, longPath, localized;
  ByteSpan volumeSpan, shortSpan, longSpan, localizedSpan;
  qsizetype pos = 0;
  while (auto length = list.word(pos)) {
    auto item = list.sub(pos, length);
    pos += length;
    const auto type = item.number<quint8>(2);
    switch (type & 0x70) {
    case 0x10:
      if (length >= 20)
        s.add("Root folder", folderName(item.guid(4)), item.span(4, 16));
      break;
    case 0x20:
      if (type & 1) {
        QByteArray volAnsi;
        volume = item.terminated(3, false, nullptr, &volumeSpan, &volAnsi);
        collectAnsi(volAnsi, ansiSamples);
      }
      break;
    case 0x40:
      if (length > 5) {
        ByteSpan locSpan;
        QByteArray locAnsi;
        auto location = item.terminated(5, false, nullptr, &locSpan, &locAnsi);
        collectAnsi(locAnsi, ansiSamples);
        s.add("Network location", location, locSpan);
        if (location.startsWith("\\\\")) {
          volume = location;
          volumeSpan = locSpan;
        }
      }
      break;
    case 0x30: {
      qsizetype end = 0;
      ByteSpan itemShortSpan;
      QByteArray itemAnsi;
      auto name =
          item.terminated(14, type & 4, &end, &itemShortSpan, &itemAnsi);
      collectAnsi(itemAnsi, ansiSamples);
      QString full = name, display;
      ByteSpan itemLongSpan = itemShortSpan;
      ByteSpan itemLocalizedSpan;

      const QString modStr = decodeDosDateTime(item.word(8), item.word(10));
      const ByteSpan modSpan = item.span(8, 4);
      QString createdStr, accessedStr, mftStr;
      ByteSpan createdSpan, accessedSpan, mftSpan;

      for (qsizetype p = end + (end % 2); p + 8 <= length;) {
        auto size = item.word(p);
        if (size < 8 || size > length - p)
          break;
        auto ext = item.sub(p, size);
        p += size;
        auto version = ext.word(2);
        if (ext.number(4) != 0xbeef0004 || version < 3) {
          s.add("Item extension", hex(ext.number(4)), ext.span());
          continue;
        }
        if (ext.size() >= 16) {
          createdStr = decodeDosDateTime(ext.word(8), ext.word(10));
          createdSpan = ext.span(8, 4);
          accessedStr = decodeDosDateTime(ext.word(12), ext.word(14));
          accessedSpan = ext.span(12, 4);
        }
        if (version >= 7 && ext.size() >= 28) {
          mftStr = formatMftReference(ext.number<quint64>(20));
          mftSpan = ext.span(20, 8);
        }
        int offset = version >= 7 ? 36 : 18;
        bool hasLocalized = ext.word(offset) != 0;
        offset += 2 + (version >= 8 ? 4 : 0) + (version >= 9 ? 4 : 0);
        ByteSpan extLongSpan;
        auto value = ext.terminated(offset, true, &end, &extLongSpan);
        if (!value.isEmpty()) {
          full = value;
          itemLongSpan = extLongSpan;
        }
        if (hasLocalized) {
          QByteArray dispAnsi;
          display = ext.terminated(end, version >= 7, nullptr,
                                   &itemLocalizedSpan, &dispAnsi);
          collectAnsi(dispAnsi, ansiSamples);
        }
      }

      if (!modStr.isEmpty())
        s.add("Item modified (" + full + ")", modStr, modSpan);
      if (!createdStr.isEmpty())
        s.add("Item created (" + full + ")", createdStr, createdSpan);
      if (!accessedStr.isEmpty())
        s.add("Item accessed (" + full + ")", accessedStr, accessedSpan);
      if (!mftStr.isEmpty())
        s.add("MFT reference (" + full + ")", mftStr, mftSpan);

      shortPath = joinPath(shortPath, name);
      longPath = joinPath(longPath, full);
      localized = joinPath(localized, display.isEmpty() ? full : display);
      shortSpan = mergeSpan(shortSpan, itemShortSpan);
      longSpan = mergeSpan(longSpan, itemLongSpan);
      localizedSpan = mergeSpan(
          localizedSpan, itemLocalizedSpan.valid() ? itemLocalizedSpan : itemLongSpan);
      break;
    }
    default:
      s.add("Item type", hex(type), item.span());
    }
  }
  require(pos + 2 == list.size());
  s.add("Volume", volume, volumeSpan);
  s.add("Short name", shortPath, shortSpan);
  s.add("Long name", longPath, longSpan);
  if (localized != longPath)
    s.add("Localized name", localized, localizedSpan);
  return joinPath(volume, longPath);
}

QString bits(quint32 mask, QString names) {
  auto labels = names.split(' ');
  QStringList result;
  for (int i = 0; i < labels.size(); ++i)
    if (mask & (1u << i))
      result << labels[i];
  return hex(mask) + "  " + result.join(", ");
}

void readExtra(Block b, Section &s, Report &report, quint32 flags,
               QList<QByteArray> &ansiSamples) {
  auto &link = report.link;
  auto id = b.number(4);
  s.add("Block", hex(id) + "  (" + QString::number(b.size()) + " bytes)",
        b.span());
  switch (id) {
  case 0xa0000001:
  case 0xa0000006:
  case 0xa0000007: {
    ByteSpan valSpan;
    QByteArray ansiVal;
    auto value = b.sub(268, 520).terminated(0, true, nullptr, &valSpan);
    if (value.isEmpty()) {
      value = b.sub(8, 260).terminated(0, false, nullptr, &valSpan, &ansiVal);
      collectAnsi(ansiVal, ansiSamples);
    }
    if (id == 0xa0000001) {
      s.add("Environment target", value, valSpan);
      report.sources.envTarget = value;
      if (link.target.isEmpty() || (flags & 0x02000000u))
        link.target = value;
    } else if (id == 0xa0000007) {
      s.add("Environment icon", value, valSpan);
      report.sources.envIcon = value;
      if (link.icon.isEmpty())
        link.icon = value;
    } else
      s.add("Darwin ID", value, valSpan);
    break;
  }
  case 0xa0000002: {
    s.add("Console font", b.sub(44, 64).text(true).section(QChar::Null, 0, 0),
          b.span(44, 64));
    s.add("Console colors", consoleColorsSummary(b.word(8)), b.span(8, 2));
    s.add("Console popup colors", consoleColorsSummary(b.word(10)),
          b.span(10, 2));
    s.add("Screen buffer size",
          QStringLiteral("%1 x %2")
              .arg(b.number<qint16>(12))
              .arg(b.number<qint16>(14)),
          b.span(12, 4));
    s.add("Window size",
          QStringLiteral("%1 x %2")
              .arg(b.number<qint16>(16))
              .arg(b.number<qint16>(18)),
          b.span(16, 4));
    const quint32 fontSize = b.number(32);
    s.add("Font size",
          QStringLiteral("%1 x %2").arg(fontSize & 0xFFFFu).arg(fontSize >> 16),
          b.span(32, 4));
    if (b.size() >= 124) {
      QStringList modes;
      if (b.number(112))
        modes << "FullScreen";
      if (b.number(116))
        modes << "QuickEdit";
      if (b.number(120))
        modes << "InsertMode";
      if (b.size() >= 128 && b.number(124))
        modes << "AutoPosition";
      s.add("Console options", modes.isEmpty() ? "None" : modes.join(", "),
            b.span(112, b.size() >= 128 ? 16 : 12));
    }
    break;
  }
  case 0xa0000003: {
    const QString machineId =
        b.sub(16, 16).text(false).section(QChar::Null, 0, 0);
    const QUuid dVol = b.guid(32);
    const QUuid dObj = b.guid(48);
    const QUuid bVol = b.guid(64);
    const QUuid bObj = b.guid(80);

    s.add("Machine ID", machineId, b.span(16, 16));
    s.add("Droid", dVol.toString(), b.span(32, 16));
    s.add("Droid", dObj.toString(), b.span(48, 16));
    s.add("Birth droid", bVol.toString(), b.span(64, 16));
    s.add("Birth droid", bObj.toString(), b.span(80, 16));

    const auto dInfo = decodeUuidV1(dObj);
    const auto bInfo = decodeUuidV1(bObj);
    auto &tr = report.tracker;
    tr.valid = true;
    tr.machineId = machineId;
    tr.droidVolume = dVol.toString();
    tr.droidObject = dObj.toString();
    tr.birthVolume = bVol.toString();
    tr.birthObject = bObj.toString();

    if (dInfo.isV1) {
      tr.macAddress = dInfo.macAddress;
      tr.createdUtc = dInfo.timestampUtc;
      tr.clockSequence = dInfo.clockSequence;
      s.add("Droid MAC",
            dInfo.macAddress +
                (dInfo.multicastOrLocal ? " (local/multicast)" : ""),
            b.span(48 + 10, 6));
      if (!dInfo.timestampUtc.isEmpty())
        s.add("Droid created (UTC)", dInfo.timestampUtc, b.span(48, 8));
    }
    if (bInfo.isV1) {
      tr.birthMacAddress = bInfo.macAddress;
      tr.birthCreatedUtc = bInfo.timestampUtc;
      if (tr.clockSequence < 0)
        tr.clockSequence = bInfo.clockSequence;
      s.add("Birth MAC",
            bInfo.macAddress +
                (bInfo.multicastOrLocal ? " (local/multicast)" : ""),
            b.span(80 + 10, 6));
      if (!bInfo.timestampUtc.isEmpty())
        s.add("Birth created (UTC)", bInfo.timestampUtc, b.span(80, 8));
    }
    if (dInfo.isV1)
      s.add("Clock sequence", QString::number(dInfo.clockSequence),
            b.span(48 + 8, 2));
    else if (bInfo.isV1)
      s.add("Clock sequence", QString::number(bInfo.clockSequence),
            b.span(80 + 8, 2));
    break;
  }
  case 0xa0000004:
    s.add("Console code page", QString::number(b.number(8)), b.span(8, 4));
    break;
  case 0xa0000005:
    s.add("Special folder", csidlName(b.number(8)), b.span(8, 4));
    break;
  case 0xa0000008: {
    ByteSpan shimSpan;
    s.add("Compatibility layer", b.terminated(8, true, nullptr, &shimSpan),
          shimSpan);
    break;
  }
  case 0xa0000009:
    readProperties(b.sub(8, b.size() - 8), s);
    break;
  case 0xa000000b:
    s.add("Known folder", folderName(b.guid(8)), b.span(8, 16));
    break;
  case 0xa000000c: {
    auto subBlock = b.sub(8, b.size() - 8);
    auto vistaPath = readItems(subBlock, s, ansiSamples);
    s.add("Vista ID list", vistaPath, subBlock.span());
    if (report.sources.idList.isEmpty() && !vistaPath.isEmpty())
      report.sources.idList = vistaPath;
    break;
  }
  }
}

} // namespace

bool hasEnvVar(const QString &path) {
  static const QRegularExpression re(
      QStringLiteral("%[A-Za-z_][A-Za-z0-9_() -]*%"));
  return re.match(path).hasMatch();
}

QString effectiveCommand(const Shortcut &link) {
  QString target = link.target.trimmed();
  const QString args = link.arguments.trimmed();
  if (target.isEmpty())
    return args;
  const bool alreadyQuoted =
      target.size() >= 2 && target.startsWith('"') && target.endsWith('"');
  if (!alreadyQuoted && target.contains(QLatin1Char(' ')))
    target = QLatin1Char('"') + target + QLatin1Char('"');
  if (args.isEmpty())
    return target;
  return target + QLatin1Char(' ') + args;
}

QString formatHotKey(quint16 code) {
  if (!code)
    return QStringLiteral("None");
  QStringList keys;
  if (code & 0x200)
    keys << QStringLiteral("Ctrl");
  if (code & 0x400)
    keys << QStringLiteral("Alt");
  if (code & 0x100)
    keys << QStringLiteral("Shift");
  const auto key = code & 0xFFu;
  if ((key >= 48 && key <= 57) || (key >= 65 && key <= 90))
    keys << QString(QChar(key));
  else if (key >= 112 && key <= 135)
    keys << QStringLiteral("F") + QString::number(key - 111);
  else if (key == 144 || key == 145)
    keys << (key == 144 ? QStringLiteral("Num Lock")
                        : QStringLiteral("Scroll Lock"));
  else if (key != 0)
    keys << hex(key);
  return keys.join(QStringLiteral(" + "));
}

quint16 parseHotKey(const QString &text) {
  const QString trimmed = text.trimmed();
  if (trimmed.isEmpty() || trimmed.compare(QStringLiteral("None"),
                                           Qt::CaseInsensitive) == 0)
    return 0;
  quint16 mods = 0;
  quint16 vk = 0;
  const auto parts = trimmed.split(QLatin1Char('+'), Qt::SkipEmptyParts);
  for (const auto &rawPart : parts) {
    const QString token = rawPart.trimmed();
    const QString lower = token.toLower();
    if (lower == QStringLiteral("ctrl") || lower == QStringLiteral("control")) {
      mods |= 0x0200u;
    } else if (lower == QStringLiteral("alt")) {
      mods |= 0x0400u;
    } else if (lower == QStringLiteral("shift")) {
      mods |= 0x0100u;
    } else if (token.size() == 1) {
      const ushort ch = token[0].toUpper().unicode();
      if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z'))
        vk = ch;
      else
        return 0;
    } else if (lower.startsWith(QLatin1Char('f')) && lower.size() >= 2 &&
               lower.size() <= 3) {
      bool ok = false;
      const int fn = lower.mid(1).toInt(&ok);
      if (ok && fn >= 1 && fn <= 24)
        vk = static_cast<quint16>(111 + fn);
      else
        return 0;
    } else if (lower == QStringLiteral("num lock") ||
               lower == QStringLiteral("numlock")) {
      vk = 144;
    } else if (lower == QStringLiteral("scroll lock") ||
               lower == QStringLiteral("scrolllock")) {
      vk = 145;
    } else if (lower.startsWith(QStringLiteral("0x"))) {
      bool ok = false;
      const uint val = lower.mid(2).toUInt(&ok, 16);
      if (ok && val > 0 && val <= 0xFFu)
        vk = static_cast<quint16>(val);
      else
        return 0;
    } else {
      return 0;
    }
  }
  return vk ? static_cast<quint16>(mods | vk) : 0;
}

Report parse(QByteArrayView data, ParseOptions options) {
  require(options.maxMiB > 0 && options.maxMiB <= 256 &&
              data.size() <= options.maxMiB * 1024 * 1024,
          "Shortcut exceeds the selected size limit.");
  require(data.size() >= 76 && data.startsWith(signature),
          "Invalid Shell Link header or class ID.");
  Block file{data, options.codePage, 0};
  Report report;
  report.fileSize = data.size();
  report.fileSha256 = sha256Hex(data);

  auto &link = report.link;
  const auto flags = file.number(20);
  const auto attrs = file.number(24);
  report.flags = flags;
  report.attributes = attrs;
  report.targetSize = file.number(52);
  link.directory = (attrs & 16u) != 0;
  link.runAsAdmin = (flags & 0x00002000u) != 0;
  link.iconIndex = file.number<qint32>(56);
  link.show = file.number(60);
  link.hotKey = file.word(64);

  report.createdUtc = formatFileTime(file.number<quint64>(28));
  report.accessedUtc = formatFileTime(file.number<quint64>(36));
  report.modifiedUtc = formatFileTime(file.number<quint64>(44));

  Section header;
  header.title = QStringLiteral("Header");
  header.span = file.span(0, 76);
  header.add(
      "Link flags",
      bits(flags,
           "IDList LinkInfo Name RelativePath WorkingDir Arguments "
           "IconLocation Unicode ForceNoLinkInfo ExpString SeparateProcess "
           "Reserved DarwinID RunAsUser ExpIcon NoPidlAlias Reserved ShimLayer "
           "ForceNoLinkTrack TargetMetadata DisableLinkPathTracking "
           "DisableKnownFolderTracking DisableKnownFolderAlias AllowLinkToLink "
           "UnaliasOnSave PreferEnvironmentPath KeepLocalIDListForUNC"),
      file.span(20, 4));
  header.add("File attributes",
             bits(attrs, "ReadOnly Hidden System Reserved Directory Archive "
                         "Device Normal Temporary Sparse ReparsePoint "
                         "Compressed Offline NotContentIndexed Encrypted"),
             file.span(24, 4));
  header.add("Target size", QString::number(report.targetSize) + " bytes",
             file.span(52, 4));
  header.add("Created",
             report.createdUtc.isEmpty() ? "Unknown" : report.createdUtc,
             file.span(28, 8));
  header.add("Accessed",
             report.accessedUtc.isEmpty() ? "Unknown" : report.accessedUtc,
             file.span(36, 8));
  header.add("Modified",
             report.modifiedUtc.isEmpty() ? "Unknown" : report.modifiedUtc,
             file.span(44, 8));
  header.add("Window", link.show == 3   ? "Maximized"
                       : link.show == 7 ? "Minimized"
                                        : "Normal",
             file.span(60, 4));
  header.add("Hotkey", formatHotKey(link.hotKey), file.span(64, 2));
  header.add("Icon index", QString::number(link.iconIndex), file.span(56, 4));
  report.sections.append(std::move(header));

  QList<QByteArray> ansiSamples;
  qsizetype pos = 76;
  QString idPath;
  if (flags & 1u) {
    const auto length = file.word(pos);
    auto idBlock = file.sub(pos + 2, length);
    Section items;
    items.title = QStringLiteral("Target ID list");
    items.span = file.span(pos, 2 + length);
    idPath = readItems(idBlock, items, ansiSamples);
    report.sources.idList = idPath;
    pos += 2 + length;
    report.sections.append(std::move(items));
  }
  if (flags & 2u) {
    auto info = file.sub(pos, file.number(pos));
    Section section;
    section.title = QStringLiteral("Link information");
    section.span = info.span();
    link.target = readInfo(info, section, ansiSamples);
    report.sources.linkInfo = link.target;
    report.sections.append(std::move(section));
    pos += info.size();
  }

  Section strings;
  strings.title = QStringLiteral("Strings");
  const qsizetype stringsStart = pos;
  QString relative;
  ByteSpan stringSpans[5];
  int bit = 4;
  const bool wide = (flags & 128u) != 0;
  QString *fields[5] = {&link.description, &relative, &link.workingDir,
                        &link.arguments, &link.icon};
  for (int i = 0; i < 5; ++i) {
    if (flags & bit) {
      const int count = file.word(pos) * (wide ? 2 : 1);
      auto slice = file.sub(pos + 2, count);
      *fields[i] = slice.text(wide);
      stringSpans[i] = file.span(pos, 2 + count);
      if (!wide)
        collectAnsi(slice.bytes.toByteArray(), ansiSamples);
      pos += 2 + count;
    }
    bit <<= 1;
  }
  strings.span = file.span(stringsStart, pos - stringsStart);
  report.sources.relativePath = relative;
  if (link.target.isEmpty())
    link.target = idPath.isEmpty() ? relative : idPath;
  strings.add("Description", link.description, stringSpans[0]);
  strings.add("Relative path", relative, stringSpans[1]);
  strings.add("Working directory", link.workingDir, stringSpans[2]);
  strings.add("Arguments", link.arguments, stringSpans[3]);
  strings.add("Icon location", link.icon, stringSpans[4]);
  report.sections.append(std::move(strings));

  Section extra;
  extra.title = QStringLiteral("Extra data");
  const qsizetype extraStart = pos;
  while (auto size = file.number(pos)) {
    require(size >= 8 && extra.fields.size() < 4096,
            "Invalid or excessive extra data.");
    readExtra(file.sub(pos, size), extra, report, flags, ansiSamples);
    pos += size;
  }
  if (pos + 4 < file.size()) {
    const qsizetype tailOffset = pos + 4;
    const qsizetype tailSize = file.size() - tailOffset;
    const auto tailBytes = file.bytes.sliced(tailOffset, tailSize);
    const auto tailSpan = file.span(tailOffset, tailSize);
    report.trailingOffset = tailOffset;
    report.trailingSize = tailSize;
    report.overlayMagic = detectOverlayMagic(tailBytes);
    report.overlaySha256 = sha256Hex(tailBytes);
    extra.add("Trailing bytes", QString::number(tailSize), tailSpan);
    extra.add("Overlay type", report.overlayMagic, tailSpan);
    extra.add("Overlay SHA-256", report.overlaySha256, tailSpan);
  }
  if (!extra.fields.isEmpty()) {
    extra.span = file.span(extraStart, file.size() - extraStart);
    report.sections.append(std::move(extra));
  }

  if (!ansiSamples.isEmpty()) {
    report.hasLegacyNonAscii = true;
    report.legacyCandidates = detectLegacyEncodings(ansiSamples);
  }
  return report;
}

} // namespace lnk
