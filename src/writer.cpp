#include "lnk.h"
#include <QtEndian>

namespace lnk {
namespace {
struct Writer {
  QByteArray bytes;

  template <class T> void put(T value) {
    auto le = qToLittleEndian(value);
    bytes.append(reinterpret_cast<const char *>(&le), sizeof le);
  }

  void patch(int offset, quint32 value) {
    qToLittleEndian(value, bytes.data() + offset);
  }

  void wide(const QString &text) {
    for (auto c : text)
      put(c.unicode());
  }

  void path(int ansiField, int wideField, const QString &text) {
    patch(ansiField, bytes.size());
    bytes.append(text.toLatin1()).append('\0');
    patch(wideField, bytes.size());
    wide(text);
    put<quint16>(0);
  }
};

// Shell clients can request the target before resolving LinkInfo. Supply a
// filesystem PIDL rooted at This PC without consulting the local filesystem.
QByteArray localItems(const QString &target, bool directory) {
  Writer items;
  items.bytes = QByteArray::fromHex("14001f50e04fd020ea3a6910a2d808002b30309d");
  items.put<quint16>(25);
  items.put<quint8>(0x2f);
  items.bytes += target.left(3).toLatin1();
  items.bytes.append(19, '\0');

  auto parts = target.mid(3).split('\\', Qt::SkipEmptyParts);
  for (qsizetype i = 0; i < parts.size(); ++i) {
    const auto &name = parts[i];
    const bool folder = directory || i + 1 < parts.size();
    const auto size = 14 + 2 * (name.size() + 2);
    // Do not truncate paths that cannot fit the 16-bit IDListSize.
    if (items.bytes.size() + size + 2 > 65535 || name == "." || name == "..")
      return {};
    items.put<quint16>(size);
    items.put<quint8>(folder ? 0x35 : 0x36); // Unicode file entry
    items.put<quint8>(0);
    items.put<quint32>(0); // size
    items.put<quint32>(0); // modification time
    items.put<quint16>(folder ? 0x10 : 0x80);
    items.wide(name);
    items.put<quint32>(0); // name terminator and no extension block
  }
  items.put<quint16>(0);
  return items.bytes;
}

QByteArray linkInfo(const QString &target, bool network) {
  Writer info;
  info.bytes.resize(36, 0);
  info.patch(4, 36);
  info.patch(8, network ? 2 : 1);
  QString suffix;
  if (network) {
    auto parts = target.mid(2).split('\\');
    if (parts.size() < 2 || parts[0].isEmpty() || parts[1].isEmpty())
      throw std::invalid_argument("Enter a server and share name.");
    Writer share;
    share.bytes.resize(28, 0);
    share.path(8, 20, "\\\\" + parts[0] + "\\" + parts[1]);
    share.patch(0, share.bytes.size());
    info.patch(20, info.bytes.size());
    info.bytes += share.bytes;
    suffix = parts.mid(2).join('\\');
  } else {
    info.patch(12, info.bytes.size());
    // VolumeID with unknown drive type and serial, empty label.
    for (auto n : {17, 0, 0, 16})
      info.put<quint32>(n);
    info.bytes.append('\0');
    info.path(16, 28, target);
  }
  info.path(24, 32, suffix);
  info.patch(0, info.bytes.size());
  return info.bytes;
}

QByteArray envBlock(quint32 blockSig, const QString &text) {
  if (text.size() > 259 || text.contains(QChar::Null))
    throw std::invalid_argument(
        "Environment path exceeds the 259-character block limit.");
  Writer block;
  block.put<quint32>(788);
  block.put<quint32>(blockSig);
  QByteArray ansi = text.toLatin1();
  ansi.truncate(259);
  ansi.resize(260, '\0');
  block.bytes += ansi;
  block.wide(text);
  block.bytes.resize(788, '\0');
  return block.bytes;
}
} // namespace

QByteArray generate(Shortcut link) {
  auto &target = link.target;
  target.replace('/', '\\');
  link.workingDir.replace('/', '\\');
  link.icon.replace('/', '\\');
  const bool network = target.startsWith("\\\\");
  const bool drive = target.size() >= 3 && target[0].toUpper() >= 'A' &&
                     target[0].toUpper() <= 'Z' && target.mid(1, 2) == ":\\";
  const bool envTarget = hasEnvVar(target);
  const bool envIcon = hasEnvVar(link.icon);
  if (target.trimmed().isEmpty() || target.size() > 32767 ||
      target.contains(QChar::Null) || target.contains('"') ||
      (!envTarget && ((target.startsWith('\\') && !network) ||
                      target.mid(drive ? 2 : 0).contains(':'))))
    throw std::invalid_argument(
        "Enter an unquoted Windows drive, UNC, relative or environment path.");
  if (link.show != 1 && link.show != 3 && link.show != 7)
    throw std::invalid_argument("Invalid window mode.");

  const QByteArray envTargetBlock =
      envTarget ? envBlock(0xA0000001u, target) : QByteArray();
  const QByteArray envIconBlock =
      envIcon ? envBlock(0xA0000007u, link.icon) : QByteArray();

  const bool absolute = network || drive;
  const auto items = drive ? localItems(target, link.directory) : QByteArray();
  quint32 flags = 0x80u | (absolute ? 2u : 0u) | (items.isEmpty() ? 0u : 1u) |
                  (link.runAsAdmin ? 0x00002000u : 0u) |
                  (envTarget ? (0x00000200u | 0x02000000u) : 0u) |
                  (envIcon ? 0x00004000u : 0u);
  Writer strings;
  quint32 bit = 4;
  for (const auto &field :
       {link.description, (absolute || envTarget) ? QString() : target,
        link.workingDir, link.arguments, link.icon}) {
    if (!field.isEmpty()) {
      if (field.size() > 65535 || field.contains(QChar::Null))
        throw std::invalid_argument("Invalid or excessively long text field.");
      flags |= bit;
      strings.put<quint16>(field.size());
      strings.wide(field);
    }
    bit <<= 1;
  }

  Writer out;
  out.bytes = signature;
  out.put(flags);
  out.put<quint32>(link.directory ? 0x10 : 0x80);
  out.bytes.resize(56, 0);
  out.put(link.iconIndex);
  out.put(link.show);
  out.put(link.hotKey);
  out.bytes.resize(76, 0);
  if (!items.isEmpty()) {
    out.put<quint16>(items.size());
    out.bytes += items;
  }
  if (absolute)
    out.bytes += linkInfo(target, network);
  out.bytes += strings.bytes;
  if (!envTargetBlock.isEmpty())
    out.bytes += envTargetBlock;
  if (!envIconBlock.isEmpty())
    out.bytes += envIconBlock;
  out.put<quint32>(0);
  return out.bytes;
}
} // namespace lnk
