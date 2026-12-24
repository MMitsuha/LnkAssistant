#include "lnk.h"
#include "block.h"
#include "guid.h"
#include <QDateTime>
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

QString readInfo(Block info, Section &s) {
  auto h = info.number(4), flags = info.number(8);
  require((h == 28 || h >= 36) && h <= info.size());
  auto suffix = info.path(24, h >= 36 ? 32 : 0, h);
  QString local, share;
  if (flags & 1) {
    auto offset = info.number(12);
    require(offset >= h);
    auto volume = info.sub(offset, info.number(offset));
    QStringList types = {
        "Unknown", "No root directory", "Removable", "Fixed", "Remote",
        "CD-ROM",  "RAM disk"};
    s.add("Drive type", types.value(volume.number(4), "Unknown"));
    s.add("Serial number", hex(volume.number(8)));
    bool wide = volume.number(12) == 20;
    s.add("Volume label", volume.path(12, wide ? 16 : 0, wide ? 20 : 16));
    s.add("Local base path (ANSI)", info.path(16, 0, h));
    local = info.path(16, h >= 36 ? 28 : 0, h);
    s.add("Local base path", local);
  }
  if (flags & 2) {
    auto offset = info.number(20);
    require(offset >= h);
    auto net = info.sub(offset, info.number(offset));
    bool wide = net.number(8) > 20;
    share = net.path(8, wide ? 20 : 0, wide ? 28 : 20);
    s.add("Network share", share);
    if (net.number(4) & 1)
      s.add("Device", net.path(12, wide ? 24 : 0, wide ? 28 : 20));
    if (net.number(4) & 2)
      s.add("Network provider", hex(net.number(16)));
  }
  s.add("Common suffix", suffix);
  return joinPath(local.isEmpty() ? share : local, suffix);
}

QString readItems(Block list, Section &s) {
  require(list.size() <= 65535, "Oversized target ID list.");
  QString volume, shortPath, longPath, localized;
  qsizetype pos = 0;
  while (auto length = list.word(pos)) {
    auto item = list.sub(pos, length);
    pos += length;
    const auto type = item.number<quint8>(2);
    switch (type & 0x70) {
    case 0x10:
      if (length >= 20)
        s.add("Root folder", folderName(item.guid(4)));
      break;
    case 0x20:
      if (type & 1)
        volume = item.terminated(3);
      break;
    case 0x40:
      if (length > 5) {
        auto location = item.terminated(5);
        s.add("Network location", location);
        if (location.startsWith("\\\\"))
          volume = location;
      }
      break;
    case 0x30: {
      qsizetype end;
      auto name = item.terminated(14, type & 4, &end);
      QString full = name, display;
      for (qsizetype p = end + (end % 2); p + 8 <= length;) {
        auto size = item.word(p);
        if (size < 8 || size > length - p)
          break;
        auto ext = item.sub(p, size);
        p += size;
        auto version = ext.word(2);
        if (ext.number(4) != 0xbeef0004 || version < 3) {
          s.add("Item extension", hex(ext.number(4)));
          continue;
        }
        int offset = version >= 7 ? 36 : 18;
        bool hasLocalized = ext.word(offset) != 0;
        offset += 2 + (version >= 8 ? 4 : 0) + (version >= 9 ? 4 : 0);
        auto value = ext.terminated(offset, true, &end);
        if (!value.isEmpty())
          full = value;
        if (hasLocalized)
          display = ext.terminated(end, version >= 7);
      }
      shortPath = joinPath(shortPath, name);
      longPath = joinPath(longPath, full);
      localized = joinPath(localized, display.isEmpty() ? full : display);
      break;
    }
    default:
      s.add("Item type", hex(type));
    }
  }
  require(pos + 2 == list.size());
  s.add("Volume", volume);
  s.add("Short name", shortPath);
  s.add("Long name", longPath);
  if (localized != longPath)
    s.add("Localized name", localized);
  return joinPath(volume, longPath);
}

QString hotKey(quint16 code) {
  if (!code)
    return "None";
  QStringList keys;
  if (code & 0x200)
    keys << "Ctrl";
  if (code & 0x400)
    keys << "Alt";
  if (code & 0x100)
    keys << "Shift";
  auto key = code & 255;
  if ((key >= 48 && key <= 57) || (key >= 65 && key <= 90))
    keys << QString(QChar(key));
  else if (key >= 112 && key <= 135)
    keys << "F" + QString::number(key - 111);
  else if (key == 144 || key == 145)
    keys << (key == 144 ? "Num Lock" : "Scroll Lock");
  else
    keys << hex(key);
  return keys.join(" + ");
}

QString bits(quint32 mask, QString names) {
  auto labels = names.split(' ');
  QStringList result;
  for (int i = 0; i < labels.size(); ++i)
    if (mask & (1u << i))
      result << labels[i];
  return hex(mask) + "  " + result.join(", ");
}

void readExtra(Block b, Section &s, Shortcut &link, quint32 flags) {
  auto id = b.number(4);
  s.add("Block", hex(id) + "  (" + QString::number(b.size()) + " bytes)");
  switch (id) {
  case 0xa0000001:
  case 0xa0000006:
  case 0xa0000007: {
    auto value = b.sub(268, 520).terminated(0, true);
    if (value.isEmpty())
      value = b.sub(8, 260).terminated(0);
    if (id == 0xa0000001) {
      s.add("Environment target", value);
      if (link.target.isEmpty() || (flags & 0x02000000))
        link.target = value;
    } else if (id == 0xa0000007) {
      s.add("Environment icon", value);
      if (link.icon.isEmpty())
        link.icon = value;
    } else
      s.add("Darwin ID", value);
    break;
  }
  case 0xa0000002:
    s.add("Console font", b.sub(44, 64).text(true).section(QChar::Null, 0, 0));
    break;
  case 0xa0000003:
    s.add("Machine ID", b.sub(16, 16).text(false).section(QChar::Null, 0, 0));
    for (int i = 0; i < 4; i++)
      s.add(i < 2 ? "Droid" : "Birth droid", b.guid(32 + i * 16).toString());
    break;
  case 0xa0000004:
    s.add("Console code page", QString::number(b.number(8)));
    break;
  case 0xa0000005:
    s.add("Special folder", hex(b.number(8)));
    break;
  case 0xa0000008:
    s.add("Compatibility layer", b.terminated(8, true));
    break;
  case 0xa0000009:
    readProperties(b.sub(8, b.size() - 8), s);
    break;
  case 0xa000000b:
    s.add("Known folder", folderName(b.guid(8)));
    break;
  case 0xa000000c:
    s.add("Vista ID list", readItems(b.sub(8, b.size() - 8), s));
    break;
  }
}
} // namespace

Report parse(QByteArrayView data, ParseOptions options) {
  require(options.maxMiB > 0 && options.maxMiB <= 256 &&
              data.size() <= options.maxMiB * 1024 * 1024,
          "Shortcut exceeds the selected size limit.");
  require(data.size() >= 76 && data.startsWith(signature),
          "Invalid Shell Link header or class ID.");
  Block file{data, options.codePage};
  Report report;
  auto &link = report.link;
  auto flags = file.number(20), attrs = file.number(24);
  link.directory = attrs & 16;
  link.iconIndex = file.number<qint32>(56);
  link.show = file.number(60);
  link.hotKey = file.word(64);
  Section header{"Header", {}};
  header.add(
      "Link flags",
      bits(flags,
           "IDList LinkInfo Name RelativePath WorkingDir Arguments "
           "IconLocation Unicode ForceNoLinkInfo ExpString SeparateProcess "
           "Reserved DarwinID RunAsUser ExpIcon NoPidlAlias Reserved ShimLayer "
           "ForceNoLinkTrack TargetMetadata DisableLinkPathTracking "
           "DisableKnownFolderTracking DisableKnownFolderAlias AllowLinkToLink "
           "UnaliasOnSave PreferEnvironmentPath KeepLocalIDListForUNC"));
  header.add("File attributes",
             bits(attrs, "ReadOnly Hidden System Reserved Directory Archive "
                         "Device Normal Temporary Sparse ReparsePoint "
                         "Compressed Offline NotContentIndexed Encrypted"));
  header.add("Target size", QString::number(file.number(52)) + " bytes");
  int offset = 28;
  for (auto label : {"Created", "Accessed", "Modified"}) {
    auto t = file.number<quint64>(offset);
    offset += 8;
    header.add(label,
               t ? QDateTime::fromMSecsSinceEpoch(
                       qint64(t / 10000) - 11644473600000LL, QTimeZone::UTC)
                       .toString(Qt::ISODateWithMs)
                 : "Unknown");
  }
  header.add("Window", link.show == 3   ? "Maximized"
                       : link.show == 7 ? "Minimized"
                                        : "Normal");
  header.add("Hotkey", hotKey(link.hotKey));
  header.add("Icon index", QString::number(link.iconIndex));
  report.sections.append(header);

  qsizetype pos = 76;
  QString idPath;
  if (flags & 1) {
    auto length = file.word(pos);
    Section items{"Target ID list", {}};
    idPath = readItems(file.sub(pos + 2, length), items);
    pos += 2 + length;
    report.sections.append(items);
  }
  if (flags & 2) {
    auto info = file.sub(pos, file.number(pos));
    Section section{"Link information", {}};
    link.target = readInfo(info, section);
    report.sections.append(section);
    pos += info.size();
  }
  Section strings{"Strings", {}};
  QString relative;
  int bit = 4;
  bool wide = flags & 128;
  for (auto field : {&link.description, &relative, &link.workingDir,
                     &link.arguments, &link.icon}) {
    if (flags & bit) {
      int count = file.word(pos) * (wide ? 2 : 1);
      *field = file.sub(pos + 2, count).text(wide);
      pos += 2 + count;
    }
    bit <<= 1;
  }
  if (link.target.isEmpty())
    link.target = idPath.isEmpty() ? relative : idPath;
  strings.add("Description", link.description);
  strings.add("Relative path", relative);
  strings.add("Working directory", link.workingDir);
  strings.add("Arguments", link.arguments);
  strings.add("Icon location", link.icon);
  report.sections.append(strings);

  Section extra{"Extra data", {}};
  while (auto size = file.number(pos)) {
    require(size >= 8 && extra.fields.size() < 4096,
            "Invalid or excessive extra data.");
    readExtra(file.sub(pos, size), extra, link, flags);
    pos += size;
  }
  if (pos + 4 < file.size())
    extra.add("Trailing bytes", QString::number(file.size() - pos - 4));
  if (!extra.fields.isEmpty())
    report.sections.append(extra);
  return report;
}
} // namespace lnk
