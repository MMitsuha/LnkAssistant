#include "forensics.h"
#include <QCryptographicHash>
#include <QDate>
#include <QDateTime>
#include <QTime>
#include <QTimeZone>
#include <QtEndian>

namespace lnk {
namespace {

QString hex32(quint32 n) {
  return QStringLiteral("0x") + QString::number(n, 16).rightJustified(8, '0');
}

bool startsWithBytes(QByteArrayView data, const unsigned char *magic,
                     qsizetype len) {
  if (data.size() < len)
    return false;
  for (qsizetype i = 0; i < len; ++i) {
    if (static_cast<unsigned char>(data[i]) != magic[i])
      return false;
  }
  return true;
}

bool isValidTextSample(QByteArrayView sample) {
  if (sample.isEmpty())
    return false;
  qsizetype pos = 0;
  if (sample.size() >= 3 &&
      static_cast<unsigned char>(sample[0]) == 0xEF &&
      static_cast<unsigned char>(sample[1]) == 0xBB &&
      static_cast<unsigned char>(sample[2]) == 0xBF) {
    pos = 3;
  }
  if (pos >= sample.size())
    return false;

  qsizetype printable = 0;
  qsizetype total = 0;
  while (pos < sample.size()) {
    const auto b = static_cast<unsigned char>(sample[pos]);
    if (b == 0)
      return false;
    if (b < 0x80) {
      ++total;
      if ((b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\r' || b == '\n')
        ++printable;
      else
        return false;
      ++pos;
      continue;
    }
    // Validate UTF-8 multi-byte sequence (ignore incomplete tail at sample
    // truncation boundary).
    qsizetype seqLen = 0;
    if ((b & 0xE0) == 0xC0 && b >= 0xC2)
      seqLen = 2;
    else if ((b & 0xF0) == 0xE0)
      seqLen = 3;
    else if ((b & 0xF8) == 0xF0 && b <= 0xF4)
      seqLen = 4;
    else
      return false;

    if (pos + seqLen > sample.size())
      break;
    for (qsizetype j = 1; j < seqLen; ++j) {
      if ((static_cast<unsigned char>(sample[pos + j]) & 0xC0) != 0x80)
        return false;
    }
    ++total;
    ++printable;
    pos += seqLen;
  }
  return total > 0 && printable * 100 >= total * 95;
}

QString colorName(quint8 index) {
  static constexpr const char *kColors[16] = {
      "Black",       "Dark Blue",   "Dark Green",   "Dark Cyan",
      "Dark Red",    "Dark Magenta","Dark Yellow",  "Gray",
      "Dark Gray",   "Blue",        "Green",        "Cyan",
      "Red",         "Magenta",     "Yellow",       "White",
  };
  return QString::fromLatin1(kColors[index & 0x0Fu]);
}

} // namespace

UuidV1Info decodeUuidV1(const QUuid &id) {
  UuidV1Info info;
  if (id.isNull())
    return info;
  const bool version1 = ((id.data3 >> 12) == 1);
  const bool dceVariant = ((id.data4[0] & 0xC0u) == 0x80u);
  if (!version1 || !dceVariant)
    return info;

  info.isV1 = true;

  const quint64 ts100ns = (quint64(id.data3 & 0x0FFFu) << 48) |
                          (quint64(id.data2) << 32) | quint64(id.data1);
  constexpr qint64 kUuidToUnix100ns = 122192928000000000LL;
  const qint64 unixMs =
      (static_cast<qint64>(ts100ns) - kUuidToUnix100ns) / 10000LL;
  const auto dt = QDateTime::fromMSecsSinceEpoch(unixMs, QTimeZone::UTC);
  if (dt.isValid())
    info.timestampUtc = dt.toString(Qt::ISODateWithMs);

  info.clockSequence =
      quint16(((quint16(id.data4[0]) & 0x3Fu) << 8) | quint16(id.data4[1]));

  info.macAddress = QStringLiteral("%1:%2:%3:%4:%5:%6")
                        .arg(id.data4[2], 2, 16, QLatin1Char('0'))
                        .arg(id.data4[3], 2, 16, QLatin1Char('0'))
                        .arg(id.data4[4], 2, 16, QLatin1Char('0'))
                        .arg(id.data4[5], 2, 16, QLatin1Char('0'))
                        .arg(id.data4[6], 2, 16, QLatin1Char('0'))
                        .arg(id.data4[7], 2, 16, QLatin1Char('0'))
                        .toUpper();
  info.multicastOrLocal = (id.data4[2] & 0x03u) != 0;
  return info;
}

QString decodeDosDateTime(quint16 dosDate, quint16 dosTime) {
  if (dosDate == 0 && dosTime == 0)
    return {};
  const int year = 1980 + ((dosDate >> 9) & 0x7F);
  const int month = (dosDate >> 5) & 0x0F;
  const int day = dosDate & 0x1F;
  const int hour = (dosTime >> 11) & 0x1F;
  const int minute = (dosTime >> 5) & 0x3F;
  const int second = (dosTime & 0x1F) * 2;
  if (!QDate::isValid(year, month, day) ||
      !QTime::isValid(hour, minute, second))
    return {};
  return QString::asprintf("%04d-%02d-%02d %02d:%02d:%02d", year, month, day,
                           hour, minute, second);
}

QString formatMftReference(quint64 raw) {
  if (raw == 0)
    return {};
  const quint64 entry = raw & 0x0000FFFFFFFFFFFFULL;
  const quint16 seq = static_cast<quint16>(raw >> 48);
  return QStringLiteral("Entry %1 (Seq %2)").arg(entry).arg(seq);
}

QString csidlName(quint32 id) {
  const char *name = nullptr;
  if ((id & 0xFFFF0000u) == 0) {
    switch (id & 0xFFu) {
    case 0x00: name = "CSIDL_DESKTOP"; break;
    case 0x01: name = "CSIDL_INTERNET"; break;
    case 0x02: name = "CSIDL_PROGRAMS"; break;
    case 0x03: name = "CSIDL_CONTROLS"; break;
    case 0x04: name = "CSIDL_PRINTERS"; break;
    case 0x05: name = "CSIDL_PERSONAL"; break;
    case 0x06: name = "CSIDL_FAVORITES"; break;
    case 0x07: name = "CSIDL_STARTUP"; break;
    case 0x08: name = "CSIDL_RECENT"; break;
    case 0x09: name = "CSIDL_SENDTO"; break;
    case 0x0A: name = "CSIDL_BITBUCKET"; break;
    case 0x0B: name = "CSIDL_STARTMENU"; break;
    case 0x0C: name = "CSIDL_MYDOCUMENTS"; break;
    case 0x0D: name = "CSIDL_MYMUSIC"; break;
    case 0x0E: name = "CSIDL_MYVIDEO"; break;
    case 0x10: name = "CSIDL_DESKTOPDIRECTORY"; break;
    case 0x11: name = "CSIDL_DRIVES"; break;
    case 0x12: name = "CSIDL_NETWORK"; break;
    case 0x13: name = "CSIDL_NETHOOD"; break;
    case 0x14: name = "CSIDL_FONTS"; break;
    case 0x15: name = "CSIDL_TEMPLATES"; break;
    case 0x16: name = "CSIDL_COMMON_STARTMENU"; break;
    case 0x17: name = "CSIDL_COMMON_PROGRAMS"; break;
    case 0x18: name = "CSIDL_COMMON_STARTUP"; break;
    case 0x19: name = "CSIDL_COMMON_DESKTOPDIRECTORY"; break;
    case 0x1A: name = "CSIDL_APPDATA"; break;
    case 0x1B: name = "CSIDL_PRINTHOOD"; break;
    case 0x1C: name = "CSIDL_LOCAL_APPDATA"; break;
    case 0x1D: name = "CSIDL_ALTSTARTUP"; break;
    case 0x1E: name = "CSIDL_COMMON_ALTSTARTUP"; break;
    case 0x1F: name = "CSIDL_COMMON_FAVORITES"; break;
    case 0x20: name = "CSIDL_INTERNET_CACHE"; break;
    case 0x21: name = "CSIDL_COOKIES"; break;
    case 0x22: name = "CSIDL_HISTORY"; break;
    case 0x23: name = "CSIDL_COMMON_APPDATA"; break;
    case 0x24: name = "CSIDL_WINDOWS"; break;
    case 0x25: name = "CSIDL_SYSTEM"; break;
    case 0x26: name = "CSIDL_PROGRAM_FILES"; break;
    case 0x27: name = "CSIDL_MYPICTURES"; break;
    case 0x28: name = "CSIDL_PROFILE"; break;
    case 0x29: name = "CSIDL_SYSTEMX86"; break;
    case 0x2A: name = "CSIDL_PROGRAM_FILESX86"; break;
    case 0x2B: name = "CSIDL_PROGRAM_FILES_COMMON"; break;
    case 0x2C: name = "CSIDL_PROGRAM_FILES_COMMONX86"; break;
    case 0x2D: name = "CSIDL_COMMON_TEMPLATES"; break;
    case 0x2E: name = "CSIDL_COMMON_DOCUMENTS"; break;
    case 0x2F: name = "CSIDL_COMMON_ADMINTOOLS"; break;
    case 0x30: name = "CSIDL_ADMINTOOLS"; break;
    case 0x31: name = "CSIDL_CONNECTIONS"; break;
    case 0x35: name = "CSIDL_COMMON_MUSIC"; break;
    case 0x36: name = "CSIDL_COMMON_PICTURES"; break;
    case 0x37: name = "CSIDL_COMMON_VIDEO"; break;
    case 0x38: name = "CSIDL_RESOURCES"; break;
    case 0x39: name = "CSIDL_RESOURCES_LOCALIZED"; break;
    case 0x3A: name = "CSIDL_COMMON_OEM_LINKS"; break;
    case 0x3B: name = "CSIDL_CDBURN_AREA"; break;
    case 0x3D: name = "CSIDL_COMPUTERSNEARME"; break;
    default: break;
    }
  }
  if (!name)
    return hex32(id);
  return hex32(id) + QStringLiteral("  ") + QString::fromLatin1(name);
}

QString networkProviderName(quint32 id) {
  const char *name = nullptr;
  switch (id) {
  case 0x00010000: name = "WNNC_NET_MSNET"; break;
  case 0x00020000: name = "WNNC_NET_LANMAN (SMB)"; break;
  case 0x00030000: name = "WNNC_NET_NETWARE"; break;
  case 0x00040000: name = "WNNC_NET_VINES"; break;
  case 0x00050000: name = "WNNC_NET_10NET"; break;
  case 0x00060000: name = "WNNC_NET_LOCUS"; break;
  case 0x00070000: name = "WNNC_NET_SUN_PC_NFS"; break;
  case 0x00080000: name = "WNNC_NET_LANSTEP"; break;
  case 0x00090000: name = "WNNC_NET_9TILES"; break;
  case 0x000A0000: name = "WNNC_NET_LANTASTIC"; break;
  case 0x000B0000: name = "WNNC_NET_AS400"; break;
  case 0x000C0000: name = "WNNC_NET_FTP_NFS"; break;
  case 0x000D0000: name = "WNNC_NET_PATHWORKS"; break;
  case 0x000E0000: name = "WNNC_NET_LIFENET"; break;
  case 0x000F0000: name = "WNNC_NET_POWERLAN"; break;
  case 0x00100000: name = "WNNC_NET_BWNFS"; break;
  case 0x00110000: name = "WNNC_NET_COGENT"; break;
  case 0x00120000: name = "WNNC_NET_FARALLON"; break;
  case 0x00130000: name = "WNNC_NET_APPLETALK"; break;
  case 0x00140000: name = "WNNC_NET_INTERGRAPH"; break;
  case 0x00150000: name = "WNNC_NET_SYMFONET"; break;
  case 0x00160000: name = "WNNC_NET_CLEARCASE"; break;
  case 0x00170000: name = "WNNC_NET_FRONTIER"; break;
  case 0x00180000: name = "WNNC_NET_BMC"; break;
  case 0x00190000: name = "WNNC_NET_DCE"; break;
  case 0x001A0000: name = "WNNC_NET_AVB"; break;
  case 0x001B0000: name = "WNNC_NET_DOCUSPACE"; break;
  case 0x001C0000: name = "WNNC_NET_MANGOSOFT"; break;
  case 0x001D0000: name = "WNNC_NET_SERNET"; break;
  case 0x001E0000: name = "WNNC_NET_RIVERFRONT1"; break;
  case 0x001F0000: name = "WNNC_NET_RIVERFRONT2"; break;
  case 0x00200000: name = "WNNC_NET_DECORB"; break;
  case 0x00210000: name = "WNNC_NET_PROTSTOR"; break;
  case 0x00220000: name = "WNNC_NET_FJ_REDIR"; break;
  case 0x00230000: name = "WNNC_NET_DISTINCT"; break;
  case 0x00240000: name = "WNNC_NET_TWINS"; break;
  case 0x00250000: name = "WNNC_NET_RDR2SAMPLE"; break;
  case 0x00260000: name = "WNNC_NET_CSC"; break;
  case 0x00270000: name = "WNNC_NET_3IN1"; break;
  case 0x00290000: name = "WNNC_NET_EXTENDNET"; break;
  case 0x002A0000: name = "WNNC_NET_STAC"; break;
  case 0x002B0000: name = "WNNC_NET_FOXBAT"; break;
  case 0x002C0000: name = "WNNC_NET_YAHOO"; break;
  case 0x002D0000: name = "WNNC_NET_EXIFS"; break;
  case 0x002E0000: name = "WNNC_NET_DAV (WebDAV)"; break;
  case 0x002F0000: name = "WNNC_NET_RDP"; break;
  case 0x00300000: name = "WNNC_NET_OBJECT_DIRE"; break;
  case 0x00310000: name = "WNNC_NET_MASFAX"; break;
  case 0x00320000: name = "WNNC_NET_HOB_NFS"; break;
  case 0x00330000: name = "WNNC_NET_SHIVA"; break;
  case 0x00340000: name = "WNNC_NET_IBMAL"; break;
  case 0x00350000: name = "WNNC_NET_LOCK"; break;
  case 0x00360000: name = "WNNC_NET_TERMSRV"; break;
  case 0x00370000: name = "WNNC_NET_SRT"; break;
  case 0x00380000: name = "WNNC_NET_QUINCY"; break;
  case 0x00390000: name = "WNNC_NET_OPENAFS"; break;
  case 0x003A0000: name = "WNNC_NET_AVID1"; break;
  case 0x003B0000: name = "WNNC_NET_DFS"; break;
  case 0x003C0000: name = "WNNC_NET_KWNP"; break;
  case 0x003D0000: name = "WNNC_NET_ZENWORKS"; break;
  case 0x003E0000: name = "WNNC_NET_VMWARE (VMware)"; break;
  case 0x003F0000: name = "WNNC_NET_RSFX"; break;
  case 0x00400000: name = "WNNC_NET_MFILES"; break;
  case 0x00410000: name = "WNNC_NET_MS_NFS"; break;
  case 0x00420000: name = "WNNC_NET_GOOGLE"; break;
  case 0x00430000: name = "WNNC_NET_NDFS"; break;
  case 0x00440000: name = "WNNC_NET_9P (WSL)"; break;
  default: break;
  }
  if (!name)
    return hex32(id);
  return hex32(id) + QStringLiteral("  ") + QString::fromLatin1(name);
}

QString detectOverlayMagic(QByteArrayView bytes) {
  if (bytes.isEmpty())
    return {};

  static constexpr unsigned char kZip[] = {'P', 'K', 0x03, 0x04};
  static constexpr unsigned char kZipEmpty[] = {'P', 'K', 0x05, 0x06};
  static constexpr unsigned char kZipSpan[] = {'P', 'K', 0x07, 0x08};
  static constexpr unsigned char kPdf[] = {'%', 'P', 'D', 'F', '-'};
  static constexpr unsigned char k7z[] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
  static constexpr unsigned char kRar[] = {'R', 'a', 'r', '!'};
  static constexpr unsigned char kGzip[] = {0x1F, 0x8B};
  static constexpr unsigned char kPng[] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
  static constexpr unsigned char kJpeg[] = {0xFF, 0xD8, 0xFF};
  static constexpr unsigned char kOle[] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
  static constexpr unsigned char kCab[] = {'M', 'S', 'C', 'F'};
  static constexpr unsigned char kElf[] = {0x7F, 'E', 'L', 'F'};

  if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z') {
    if (bytes.size() >= 0x40) {
      const quint32 peOff = qFromLittleEndian<quint32>(bytes.data() + 0x3C);
      if (peOff <= static_cast<quint32>(bytes.size() - 4) &&
          bytes[peOff] == 'P' && bytes[peOff + 1] == 'E' &&
          bytes[peOff + 2] == 0 && bytes[peOff + 3] == 0) {
        return QStringLiteral("PE executable (MZ)");
      }
    }
    return QStringLiteral("PE / DOS executable (MZ)");
  }
  if (startsWithBytes(bytes, kZip, sizeof(kZip)) ||
      startsWithBytes(bytes, kZipEmpty, sizeof(kZipEmpty)) ||
      startsWithBytes(bytes, kZipSpan, sizeof(kZipSpan)))
    return QStringLiteral("ZIP / DOCX / JAR archive");
  if (startsWithBytes(bytes, kPdf, sizeof(kPdf)))
    return QStringLiteral("PDF document");
  if (startsWithBytes(bytes, k7z, sizeof(k7z)))
    return QStringLiteral("7-Zip archive");
  if (startsWithBytes(bytes, kRar, sizeof(kRar)))
    return QStringLiteral("RAR archive");
  if (startsWithBytes(bytes, kGzip, sizeof(kGzip)))
    return QStringLiteral("GZIP compressed data");
  if (startsWithBytes(bytes, kPng, sizeof(kPng)))
    return QStringLiteral("PNG image");
  if (startsWithBytes(bytes, kJpeg, sizeof(kJpeg)))
    return QStringLiteral("JPEG image");
  if (startsWithBytes(bytes, kOle, sizeof(kOle)))
    return QStringLiteral("OLE / Compound document");
  if (startsWithBytes(bytes, kCab, sizeof(kCab)))
    return QStringLiteral("Microsoft Cabinet archive (CAB)");
  if (startsWithBytes(bytes, kElf, sizeof(kElf)))
    return QStringLiteral("ELF executable");

  const auto sample = bytes.first(qMin<qsizetype>(bytes.size(), 2048));
  if (isValidTextSample(sample)) {
    QByteArrayView textBytes = sample;
    if (textBytes.size() >= 3 &&
        static_cast<unsigned char>(textBytes[0]) == 0xEF &&
        static_cast<unsigned char>(textBytes[1]) == 0xBB &&
        static_cast<unsigned char>(textBytes[2]) == 0xBF) {
      textBytes = textBytes.sliced(3);
    }
    const QString text = QString::fromUtf8(textBytes).trimmed();
    const QString lower = text.toLower();

    if (lower.startsWith(QStringLiteral("#!")))
      return QStringLiteral("Shell script (shebang)");
    if (lower.startsWith(QStringLiteral("<?xml")))
      return QStringLiteral("XML document");
    if (lower.contains(QStringLiteral("<hta:application")))
      return QStringLiteral("HTA script");
    if (lower.startsWith(QStringLiteral("<!doctype html")) ||
        lower.startsWith(QStringLiteral("<html")) ||
        lower.contains(QStringLiteral("<script")))
      return QStringLiteral("HTML / script");
    if (lower.contains(QStringLiteral("powershell")) ||
        lower.contains(QStringLiteral("invoke-expression")) ||
        lower.contains(QStringLiteral("iex ")) ||
        lower.contains(QStringLiteral("iex(")) ||
        lower.contains(QStringLiteral("frombase64string")) ||
        lower.contains(QStringLiteral("new-object")) ||
        lower.contains(QStringLiteral("downloadstring")) ||
        lower.contains(QStringLiteral("start-process")) ||
        lower.contains(QStringLiteral("$env:")) ||
        lower.contains(QStringLiteral("set-executionpolicy")) ||
        lower.contains(QStringLiteral("-encodedcommand")) ||
        lower.contains(QStringLiteral("param(")))
      return QStringLiteral("PowerShell script");
    if (lower.contains(QStringLiteral("@echo")) ||
        lower.contains(QStringLiteral("echo off")) ||
        lower.contains(QStringLiteral("cmd.exe")) ||
        lower.contains(QStringLiteral("cmd /c")) ||
        lower.contains(QStringLiteral("setlocal")) ||
        lower.contains(QStringLiteral("%~dp0")) ||
        lower.contains(QStringLiteral("%comspec%")))
      return QStringLiteral("Batch / CMD script");
    if (lower.contains(QStringLiteral("wscript.")) ||
        lower.contains(QStringLiteral("createobject(")) ||
        lower.contains(QStringLiteral("on error resume next")) ||
        lower.contains(QStringLiteral("activexobject")))
      return QStringLiteral("VBScript / WSH script");
    return QStringLiteral("UTF-8 / ASCII text");
  }

  return QStringLiteral("Binary / unknown");
}

QString sha256Hex(QByteArrayView bytes) {
  return QString::fromLatin1(
      QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString consoleColorsSummary(quint16 attrs) {
  const auto fg = static_cast<quint8>(attrs & 0x0Fu);
  const auto bg = static_cast<quint8>((attrs >> 4) & 0x0Fu);
  return QStringLiteral("FG: %1, BG: %2 (0x%3)")
      .arg(colorName(fg), colorName(bg))
      .arg(attrs, 4, 16, QLatin1Char('0'));
}

} // namespace lnk
