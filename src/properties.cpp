#include "block.h"
#include <QDateTime>
#include <QTimeZone>

namespace lnk::detail {
namespace {
QString propertyName(const QUuid &format, quint32 id) {
  if (format == QUuid("9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3")) {
    switch (id) {
    case 2:
      return "AppUserModel.RelaunchCommand";
    case 3:
      return "AppUserModel.RelaunchIconResource";
    case 4:
      return "AppUserModel.RelaunchDisplayNameResource";
    case 5:
      return "AppUserModel.ID";
    case 6:
      return "AppUserModel.IsDestListSeparator";
    case 7:
      return "AppUserModel.IsDestListLink";
    case 8:
      return "AppUserModel.ExcludeFromShowInNewInstall";
    case 9:
      return "AppUserModel.PreventPinning";
    case 10:
      return "AppUserModel.BestShortcut";
    case 11:
      return "AppUserModel.IsDualMode";
    case 12:
      return "AppUserModel.StartPinOption";
    case 14:
      return "AppUserModel.HostEnvironment";
    case 15:
      return "AppUserModel.PackageInstallPath";
    case 17:
      return "AppUserModel.PackageFamilyName";
    case 18:
      return "AppUserModel.PackageFullName";
    case 19:
      return "AppUserModel.ParentID";
    case 26:
      return "AppUserModel.ToastActivatorCLSID";
    }
  }
  if (format == QUuid("b725f130-47ef-101a-a5f1-02608c9eebac")) {
    switch (id) {
    case 2:
      return "Directory";
    case 4:
      return "StorageType";
    case 10:
      return "ItemNameDisplay";
    case 12:
      return "Size";
    case 13:
      return "Attributes";
    case 14:
      return "DateModified";
    case 15:
      return "DateCreated";
    case 16:
      return "DateAccessed";
    }
  }
  if (format == QUuid("b9b4b3fc-2b51-4a42-b5d8-324146afcf25")) {
    switch (id) {
    case 1:
      return "Link.TargetExtension";
    case 2:
      return "Link.TargetParsingPath";
    case 3:
      return "Link.TargetSFGAOFlags";
    case 4:
      return "Link.TargetUrl";
    case 5:
      return "Link.Status";
    case 8:
      return "Link.TargetSFGAOFlagsStrings";
    }
  }
  if (format == QUuid("446d16b1-8dad-4870-a748-402ea43d788c")) {
    switch (id) {
    case 100:
      return "ItemFolderPathDisplayNarrow";
    case 101:
      return "Volume.IsMappedDrive";
    case 102:
      return "Volume.IsRoot";
    case 104:
      return "Volume.Id";
    }
  }
  if (format == QUuid("28636aa6-953d-11d2-b5d6-00c04fd918d0")) {
    switch (id) {
    case 4:
      return "ParsingName";
    case 11:
      return "Link.Arguments";
    case 12:
      return "ParsingPath";
    case 30:
      return "ComputerName";
    case 34:
      return "ItemPathDisplay";
    case 38:
      return "ItemFolderPathDisplay";
    }
  }
  if (format == QUuid("f29f85e0-4ff9-1068-ab91-08002b27b3d9")) {
    switch (id) {
    case 2:
      return "Title";
    case 3:
      return "Subject";
    case 4:
      return "Author";
    case 5:
      return "Keywords";
    case 6:
      return "Comments";
    case 8:
      return "LastAuthor";
    case 18:
      return "ApplicationName";
    }
  }
  if (format == QUuid("e3e0584c-b788-4a5a-bb20-7f5a44c9acdd")) {
    switch (id) {
    case 6:
      return "ItemPathDisplayNarrow";
    case 7:
      return "ItemFolderNameDisplay";
    }
  }
  return "Property " + QString::number(id);
}

QString propertyValue(Block typed) {
  auto type = typed.word(0);
  auto data = typed.sub(4, typed.size() - 4);
  switch (type) {
  case 0:
    return "(empty)";
  case 1:
    return "(null)";
  case 2:
    return QString::number(data.number<qint16>(0));
  case 3:
  case 22:
    return QString::number(data.number<qint32>(0));
  case 11:
    return data.word(0) ? "True" : "False";
  case 16:
    return QString::number(data.number<qint8>(0));
  case 17:
    return QString::number(data.number<quint8>(0));
  case 18:
    return QString::number(data.word(0));
  case 19:
  case 23:
    return QString::number(data.number(0));
  case 20:
    return QString::number(data.number<qint64>(0));
  case 21:
    return QString::number(data.number<quint64>(0));
  case 8:
  case 30:
  case 31: {
    qsizetype length = data.number(0);
    if (type == 31)
      length *= 2;
    require(length <= 1024 * 1024, "Excessively long property string.");
    auto value = data.sub(4, length).text(type != 30);
    if (value.endsWith(QChar::Null))
      value.chop(1);
    return value.isEmpty() ? "(empty string)" : value;
  }
  case 0x101f: {
    auto count = data.number(0);
    require(count <= 4096 && data.size() <= 1024 * 1024,
            "Property list too large.");
    QStringList strings;
    qsizetype offset = 4;
    for (quint32 i = 0; i < count; i++) {
      qsizetype bytes = qsizetype(data.number(offset)) * 2;
      offset += 4;
      auto text = data.sub(offset, bytes).text(true);
      if (text.endsWith(QChar::Null))
        text.chop(1);
      strings.append(text);
      offset += (bytes + 3) & ~qsizetype(3);
    }
    return strings.isEmpty() ? "(empty list)" : strings.join(", ");
  }
  case 64: {
    auto t = data.number<quint64>(0);
    return t ? QDateTime::fromMSecsSinceEpoch(
                   qint64(t / 10000) - 11644473600000LL, QTimeZone::UTC)
                   .toString(Qt::ISODateWithMs)
             : "Unknown";
  }
  case 72:
    return data.guid(0).toString();
  default:
    return QString("VT 0x%1 · %2 bytes · %3")
        .arg(type, 4, 16, QChar('0'))
        .arg(data.size())
        .arg(QString::fromLatin1(
            data.bytes.first(qMin<qsizetype>(32, data.size()))
                .toByteArray()
                .toHex(' ')));
  }
}
} // namespace

void readProperties(Block store, Section &s) {
  qsizetype pos = 0;
  while (auto size = store.number(pos)) {
    auto storage = store.sub(pos, size);
    pos += size;
    require(storage.number(4) == 0x53505331,
            "Invalid property storage version.");
    auto format = storage.guid(8);
    bool named = format == QUuid("d5cdd505-2e9c-101b-9397-08002b2cf9ae");
    require(s.fields.size() < 4096, "Too many stored properties.");
    s.add("Property format", format.toString(), storage.span(8, 16));
    qsizetype offset = 24;
    while (auto length = storage.number(offset)) {
      require(s.fields.size() < 4096, "Too many stored properties.");
      auto entry = storage.sub(offset, length);
      offset += length;
      auto id = entry.number(4);
      qsizetype start = 9;
      QString name;
      if (named) {
        require(id >= 2 && id <= 65536 && id % 2 == 0,
                "Invalid property name length.");
        name = entry.sub(start, id).terminated(0, true);
        start += id;
      } else
        name = propertyName(format, id);
      s.add(name, propertyValue(entry.sub(start, entry.size() - start)),
            entry.span());
    }
  }
}
} // namespace lnk::detail
