#include "batch.h"
#include "diff.h"
#include "export.h"
#include "forensics.h"
#include "i18n.h"
#include "jumplist.h"
#include "lnk.h"
#include "pathmap.h"
#include "security.h"
#include "urlshortcut.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QtEndian>

using namespace lnk;

namespace {

void check(bool ok, const char *expr, int line) {
  if (!ok)
    qFatal("Feature test failed at line %d: %s", line, expr);
}
#define CHECK(expr) check(bool(expr), #expr, __LINE__)

template <class T> void appendLE(QByteArray &out, T val) {
  T le = qToLittleEndian(val);
  out.append(reinterpret_cast<const char *>(&le), sizeof(le));
}

// Build a valid OLE CFB v3 .automaticDestinations-ms containing
// Root Entry (with MiniStream), stream "1" (embedded .lnk in MiniFAT),
// and "DestList" (v3 metadata in MiniFAT).
QByteArray makeAutomaticDestinations(const QByteArray &lnkPayload) {
  // Build DestList v3 payload (32-byte header + 130-byte fixed entry + UTF-16 path + 4 trailing)
  const QString pathHint = QStringLiteral(R"(C:\Docs\Quarter.pdf)");
  QByteArray destList(32 + 130 + pathHint.size() * 2 + 4, '\0');
  qToLittleEndian<quint32>(3, destList.data() + 0); // version 3
  qToLittleEndian<quint32>(1, destList.data() + 4); // total entries = 1
  const int eOff = 32;
  const QByteArray host("WIN11-HOST");
  memcpy(destList.data() + eOff + 0x48, host.constData(), host.size());
  qToLittleEndian<quint32>(1, destList.data() + eOff + 0x58); // entry ID = 1 ("1")
  qToLittleEndian<quint64>(133500000000000000ULL, destList.data() + eOff + 0x64);
  qToLittleEndian<qint32>(0, destList.data() + eOff + 0x6C);  // pinned at 0
  qToLittleEndian<quint32>(7, destList.data() + eOff + 0x74); // accessCount = 7
  qToLittleEndian<quint16>(quint16(pathHint.size()), destList.data() + eOff + 0x80);
  for (int i = 0; i < pathHint.size(); ++i)
    qToLittleEndian<quint16>(pathHint[i].unicode(),
                             destList.data() + eOff + 130 + i * 2);

  // Pack both streams into 64-byte mini-sectors inside Root Entry's MiniStream
  const int lnkMiniCount = (lnkPayload.size() + 63) / 64;
  const int destMiniCount = (destList.size() + 63) / 64;
  QByteArray miniStream((lnkMiniCount + destMiniCount) * 64, '\0');
  memcpy(miniStream.data(), lnkPayload.constData(), lnkPayload.size());
  memcpy(miniStream.data() + lnkMiniCount * 64, destList.constData(),
         destList.size());

  const int miniStreamSectors = (miniStream.size() + 511) / 512;
  // Sector layout (512 bytes per sector, file offset = (sec + 1) * 512):
  // Sector 0: FAT
  // Sector 1: Directory (Root + "1" + "DestList")
  // Sector 2: MiniFAT
  // Sectors 3..(3+miniStreamSectors-1): Root Entry MiniStream
  QByteArray file(512 * (1 + 3 + miniStreamSectors), '\0');
  auto writeU16 = [&](int off, quint16 v) {
    qToLittleEndian(v, file.data() + off);
  };
  auto writeU32 = [&](int off, quint32 v) {
    qToLittleEndian(v, file.data() + off);
  };

  // Header
  const QByteArray magic = QByteArray::fromHex("d0cf11e0a1b11ae1");
  memcpy(file.data(), magic.constData(), 8);
  writeU16(24, 0x003e); // minor version
  writeU16(26, 0x0003); // major version 3
  writeU16(28, 0xfffe); // little-endian
  writeU16(30, 9);      // sector shift = 512
  writeU16(32, 6);      // mini sector shift = 64
  writeU32(44, 1);      // 1 FAT sector
  writeU32(48, 1);      // first directory sector = 1
  writeU32(56, 4096);   // mini stream cutoff
  writeU32(60, 2);      // first mini-FAT sector = 2
  writeU32(64, 1);      // 1 mini-FAT sector
  writeU32(68, 0xfffffffe); // first DIFAT = ENDOFCHAIN
  writeU32(72, 0);          // DIFAT count
  writeU32(76, 0);          // DIFAT[0] = sector 0
  for (int i = 1; i < 109; ++i)
    writeU32(76 + i * 4, 0xffffffffu);

  // Sector 0 (offset 512): FAT
  const int fatOff = 512;
  for (int i = 0; i < 128; ++i)
    writeU32(fatOff + i * 4, 0xffffffffu);
  writeU32(fatOff + 0 * 4, 0xfffffffdu); // FATSECT
  writeU32(fatOff + 1 * 4, 0xfffffffeu); // Dir ENDOFCHAIN
  writeU32(fatOff + 2 * 4, 0xfffffffeu); // MiniFAT ENDOFCHAIN
  for (int i = 0; i < miniStreamSectors; ++i) {
    quint32 next =
        (i + 1 < miniStreamSectors) ? quint32(3 + i + 1) : 0xfffffffeu;
    writeU32(fatOff + (3 + i) * 4, next);
  }

  // Sector 1 (offset 1024): Directory entries (128 bytes each)
  auto writeDirEntry = [&](int idx, const QString &name, quint8 type,
                           quint32 left, quint32 right, quint32 child,
                           quint32 startSec, quint32 size) {
    int off = 1024 + idx * 128;
    for (int i = 0; i < name.size(); ++i)
      writeU16(off + i * 2, name[i].unicode());
    writeU16(off + 64, quint16((name.size() + 1) * 2));
    file[off + 66] = char(type);
    file[off + 67] = char(1); // black
    writeU32(off + 68, left);
    writeU32(off + 72, right);
    writeU32(off + 76, child);
    writeU32(off + 116, startSec);
    writeU32(off + 120, size);
  };
  writeDirEntry(0, "Root Entry", 5, 0xffffffffu, 0xffffffffu, 1, 3,
                quint32(miniStream.size()));
  writeDirEntry(1, "1", 2, 0xffffffffu, 2, 0xffffffffu, 0,
                quint32(lnkPayload.size()));
  writeDirEntry(2, "DestList", 2, 0xffffffffu, 0xffffffffu, 0xffffffffu,
                quint32(lnkMiniCount), quint32(destList.size()));

  // Sector 2 (offset 1536): MiniFAT
  const int mfOff = 1536;
  for (int i = 0; i < 128; ++i)
    writeU32(mfOff + i * 4, 0xffffffffu);
  for (int i = 0; i < lnkMiniCount; ++i) {
    quint32 next = (i + 1 < lnkMiniCount) ? quint32(i + 1) : 0xfffffffeu;
    writeU32(mfOff + i * 4, next);
  }
  for (int i = 0; i < destMiniCount; ++i) {
    quint32 next = (i + 1 < destMiniCount) ? quint32(lnkMiniCount + i + 1)
                                           : 0xfffffffeu;
    writeU32(mfOff + (lnkMiniCount + i) * 4, next);
  }

  // Sector 3+ (offset 2048): Root Entry MiniStream
  memcpy(file.data() + 2048, miniStream.constData(), miniStream.size());
  return file;
}

QByteArray makeTrackerBlock(const QString &machineId, const QUuid &droidObj) {
  QByteArray b(96, '\0');
  qToLittleEndian<quint32>(96, b.data() + 0);
  qToLittleEndian<quint32>(0xa0000003u, b.data() + 4);
  qToLittleEndian<quint32>(88, b.data() + 8);
  qToLittleEndian<quint32>(0, b.data() + 12);
  QByteArray mid = machineId.toLatin1().left(15);
  memcpy(b.data() + 16, mid.constData(), mid.size());
  auto writeUuid = [&](int off, const QUuid &u) {
    QByteArray raw = u.toRfc4122();
    // Windows GUID stores first 3 fields in little-endian
    qToLittleEndian<quint32>(u.data1, b.data() + off);
    qToLittleEndian<quint16>(u.data2, b.data() + off + 4);
    qToLittleEndian<quint16>(u.data3, b.data() + off + 6);
    memcpy(b.data() + off + 8, u.data4, 8);
    Q_UNUSED(raw);
  };
  QUuid vol("11223344-5566-4777-8888-99aabbccddee");
  writeUuid(32, vol);
  writeUuid(48, droidObj);
  writeUuid(64, vol);
  writeUuid(80, droidObj);
  return b;
}

} // namespace

int main(int argc, char **argv) {
  QCoreApplication app(argc, argv);

  // 1. Forensics primitives
  {
    CHECK(sha256Hex("abc") ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // Known RFC 4122 UUID v1 (timestamp 2023-..., MAC 00:11:22:33:44:55)
    QUuid v1("6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    auto info = decodeUuidV1(v1);
    CHECK(info.isV1);
    CHECK(info.macAddress == "00:C0:4F:D4:30:C8");
    CHECK(!info.timestampUtc.isEmpty());
    CHECK(info.clockSequence == 0x00b4);
    QUuid v4("550e8400-e29b-41d4-a716-446655440000");
    CHECK(!decodeUuidV1(v4).isV1);

    CHECK(decodeDosDateTime(0, 0).isEmpty());
    // 2024-06-15 14:30:20 => date: ((2024-1980)<<9)|(6<<5)|15 = 0x58CF
    // time: (14<<11)|(30<<5)|(20/2) = 0x73CA
    CHECK(decodeDosDateTime(0x58CF, 0x73CA) == "2024-06-15 14:30:20");
    CHECK(formatMftReference((quint64(5) << 48) | 123456ULL).contains("123456"));
    CHECK(formatMftReference((quint64(5) << 48) | 123456ULL).contains("5"));
    CHECK(csidlName(0x16).contains("CSIDL_COMMON_STARTMENU"));
    CHECK(networkProviderName(0x002E0000u).contains("DAV"));
    CHECK(networkProviderName(0x00020000u).contains("LANMAN"));
    CHECK(detectOverlayMagic(QByteArray("MZ\x90\x00", 4)).contains("PE"));
    CHECK(detectOverlayMagic(QByteArray("PK\x03\x04test", 8)).contains("ZIP"));
    CHECK(detectOverlayMagic(QByteArray("%PDF-1.7\n", 9)).contains("PDF"));
  }

  // 2. Writer & parser: RunAsAdmin + %ENV% + effectiveCommand + ByteSpans + Tracker + Overlay
  {
    Shortcut s;
    s.target = R"(%SystemRoot%\System32\cmd.exe)";
    s.description = "Admin shell";
    s.workingDir = R"(%USERPROFILE%)";
    s.arguments = "/k echo hello";
    s.icon = R"(%SystemRoot%\System32\imageres.dll)";
    s.iconIndex = -101;
    s.show = 1;
    s.hotKey = parseHotKey("Ctrl + Alt + N");
    s.runAsAdmin = true;
    CHECK(s.hotKey == 0x064E);
    CHECK(formatHotKey(s.hotKey) == "Ctrl + Alt + N");
    CHECK(hasEnvVar(s.target));
    CHECK(effectiveCommand(s).contains("cmd.exe"));
    CHECK(effectiveCommand(s).contains("/k echo hello"));

    auto bytes = generate(s);
    auto rep = parse(bytes);
    CHECK(rep.link.target == s.target);
    CHECK(rep.link.icon == s.icon);
    CHECK(rep.link.runAsAdmin);
    CHECK((rep.flags & 0x00002000u) != 0);
    CHECK(rep.sources.envTarget == s.target);
    CHECK(rep.sources.envIcon == s.icon);
    CHECK(!rep.fileSha256.isEmpty());
    CHECK(!rep.sections.isEmpty());
    CHECK(rep.sections.first().span.offset == 0);
    CHECK(rep.sections.first().span.length == 76);

    // Inject TrackerDataBlock + PE overlay before/after terminal block
    QByteArray withForensics = bytes.left(bytes.size() - 4);
    QUuid droidObj("6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    withForensics += makeTrackerBlock("WORKSTATION01", droidObj);
    withForensics.append(4, '\0'); // terminal block
    QByteArray overlay("MZ\x90\x00\x03\x00\x00\x00FAKE_PE_PAYLOAD", 23);
    withForensics += overlay;

    auto frep = parse(withForensics);
    CHECK(frep.tracker.valid);
    CHECK(frep.tracker.machineId == "WORKSTATION01");
    CHECK(frep.tracker.macAddress == "00:C0:4F:D4:30:C8");
    CHECK(!frep.tracker.createdUtc.isEmpty());
    CHECK(frep.trailingSize == overlay.size());
    CHECK(frep.trailingOffset == withForensics.size() - overlay.size());
    CHECK(frep.overlayMagic.contains("PE"));
    CHECK(frep.overlaySha256 == sha256Hex(overlay));
  }

  // 3. Legacy non-ASCII encoding auto-detection
  {
    QByteArray header = signature;
    header.resize(76, '\0');
    header[20] = 4; // HasName, ANSI (not Unicode)
    // GBK bytes for "中文测试" (d6 d0 ce c4 b2 e2 ca d4)
    QByteArray gbkLnk =
        header + QByteArray::fromHex("0800d6d0cec4b2e2cad400000000");
    auto rep = parse(gbkLnk, {1252, 16});
    CHECK(rep.hasLegacyNonAscii);
    CHECK(!rep.legacyCandidates.isEmpty());
    bool foundGbk = false;
    for (const auto &c : rep.legacyCandidates) {
      if (c.codePage == 936 && c.preview.contains(QStringLiteral("中文测试")))
        foundGbk = true;
    }
    CHECK(foundGbk);
  }

  // 4. Security audit engine
  {
    auto benignBytes =
        generate({R"(C:\Windows\System32\notepad.exe)", "Notes", R"(C:\Notes)",
                  "notes.txt"});
    auto benignAudit = audit(parse(benignBytes), "Notes.lnk", benignBytes);
    CHECK(benignAudit.level == RiskLevel::Clean);

    Shortcut evil;
    evil.target = R"(C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe)";
    evil.arguments = QString(120, ' ') +
                     "-w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=";
    evil.icon = R"(\\198.51.100.10\share\fake.ico)";
    evil.show = 7; // Minimized
    auto evilBytes = generate(evil);
    evilBytes += QByteArray("MZ\x90\x00" + QByteArray(80, 'A'));
    auto evilRep = parse(evilBytes);
    auto evilAudit = audit(evilRep, "Invoice.pdf.lnk", evilBytes);
    CHECK(evilAudit.level >= RiskLevel::High);
    QStringList ruleIds;
    for (const auto &f : evilAudit.findings)
      ruleIds << f.ruleId;
    CHECK(ruleIds.contains("ARG-PADDING"));
    CHECK(ruleIds.contains("LOLBIN-EXEC"));
    CHECK(ruleIds.contains("CMD-OBFUSCATION"));
    CHECK(ruleIds.contains("NTLM-ICON-LEAK"));
    CHECK(ruleIds.contains("ICON-MASQUERADE"));
    CHECK(ruleIds.contains("HIDDEN-WINDOW"));
    CHECK(ruleIds.contains("TRAILING-OVERLAY"));
  }

  // 5. .url Internet Shortcut parser, writer, report, audit
  {
    UrlShortcut u;
    u.url = "https://example.com/docs";
    u.iconFile = R"(C:\Icons\web.ico)";
    u.iconIndex = 2;
    auto uBytes = generateUrl(u);
    auto parsed = parseUrl(uBytes);
    CHECK(parsed.url == u.url);
    CHECK(parsed.iconFile == u.iconFile);
    CHECK(parsed.iconIndex == 2);
    auto uRep = urlToReport(parsed);
    CHECK(uRep.link.target == u.url);
    CHECK(auditUrl(parsed, "Docs.url").level == RiskLevel::Clean);

    UrlShortcut badUrl;
    badUrl.url = "file://198.51.100.10/share/payload.exe";
    badUrl.iconFile = R"(\\198.51.100.10\share\icon.ico)";
    auto badAudit = auditUrl(badUrl, "Report.pdf.url");
    CHECK(badAudit.level >= RiskLevel::High);
  }

  // 6. Jump Lists (.automaticDestinations-ms & .customDestinations-ms)
  {
    auto embedded = generate({R"(C:\Docs\Quarter.pdf)", "Quarter"});
    auto autoDest = makeAutomaticDestinations(embedded);
    CHECK(looksLikeJumpList(autoDest));
    auto jl = parseJumpList(autoDest, "1b4dd67f29cb1962.automaticDestinations-ms");
    CHECK(jl.appId == "1b4dd67f29cb1962");
    CHECK(jl.entries.size() == 1);
    CHECK(jl.entries.first().error.isEmpty());
    CHECK(jl.entries.first().report.link.target == R"(C:\Docs\Quarter.pdf)");
    CHECK(jl.entries.first().hostname == "WIN11-HOST");
    CHECK(jl.entries.first().accessCount == 7);
    CHECK(jl.entries.first().pinStatus == 0);

    // CustomDestinations with 2 embedded shortcuts
    QByteArray custom;
    appendLE<quint32>(custom, 2); // version
    appendLE<quint32>(custom, 1); // category count
    appendLE<quint32>(custom, 0);
    custom += embedded;
    custom += QByteArray::fromHex("abfbbfba");
    custom += generate({R"(C:\Docs\Summary.docx)", "Summary"});
    CHECK(looksLikeJumpList(custom));
    auto cjl = parseJumpList(custom, "abcd1234abcd1234.customDestinations-ms");
    CHECK(cjl.entries.size() == 2);
    CHECK(cjl.entries[0].report.link.target == R"(C:\Docs\Quarter.pdf)");
    CHECK(cjl.entries[1].report.link.target == R"(C:\Docs\Summary.docx)");

    auto jlJson = QJsonDocument::fromJson(jumpListToJson(jl));
    CHECK(jlJson.isObject());
  }

  // 7. Diff, Batch scan, Path Migration, and Exporters
  {
    QTemporaryDir dir;
    CHECK(dir.isValid());
    QDir(dir.path()).mkpath("sub");

    auto writeBytes = [](const QString &p, const QByteArray &b) {
      QFile f(p);
      CHECK(f.open(QIODevice::WriteOnly));
      CHECK(f.write(b) == b.size());
    };
    auto aBytes = generate({R"(D:\OldTools\app.exe)", "Tool A", R"(D:\OldTools)",
                            "--fast", R"(D:\OldTools\app.ico)"});
    auto bBytes = generate({R"(D:\OldTools\app.exe)", "Tool A", R"(D:\OldTools)",
                            "--verbose", R"(D:\OldTools\app.ico)", 0, 1, 0,
                            false, true});
    writeBytes(dir.filePath("a.lnk"), aBytes);
    writeBytes(dir.filePath("sub/b.lnk"), bBytes);
    writeBytes(dir.filePath("site.url"),
               generateUrl({"https://example.org", {}, 0, {}, 0, {}, {}, {}, 0}));

    // Diff
    auto diff = diffReports(parse(aBytes), parse(bBytes), "a.lnk", "b.lnk");
    CHECK(diff.changedCount > 0);
    CHECK(QJsonDocument::fromJson(diffToJson(diff)).isObject());
    CHECK(diffToMarkdown(diff).contains("a.lnk"));

    // Batch scan
    auto items = scanPaths({dir.path()}, true);
    CHECK(items.size() == 3);
    auto batchDoc = QJsonDocument::fromJson(batchToJson(items));
    CHECK(batchDoc.isObject() && batchDoc.object()["items"].toArray().size() == 3);
    CHECK(batchToCsv(items).contains("Target"));
    CHECK(batchToMarkdown(items).contains("a.lnk"));

    // Report JSON / Markdown
    auto repA = parse(aBytes);
    auto audA = audit(repA, "a.lnk", aBytes);
    CHECK(QJsonDocument::fromJson(toJson(repA, audA, "a.lnk")).isObject());
    CHECK(toMarkdown(repA, audA, "a.lnk").contains(R"(D:\OldTools\app.exe)"));

    // Migration
    auto changes = previewMigration(items, R"(D:\OldTools)", R"(E:\NewTools)");
    CHECK(changes.size() == 2);
    CHECK(changes[0].targetChanged && changes[0].workingDirChanged &&
          changes[0].iconChanged);

    QTemporaryDir outDir;
    CHECK(outDir.isValid());
    auto res = applyMigration(changes, outDir.path());
    CHECK(res.written == 2);
    CHECK(res.errors.isEmpty());

    QFile migrated(outDir.filePath("a.lnk"));
    CHECK(migrated.open(QIODevice::ReadOnly));
    auto migratedRep = parse(migrated.readAll());
    CHECK(migratedRep.link.target == R"(E:\NewTools\app.exe)");
    CHECK(migratedRep.link.workingDir == R"(E:\NewTools)");
    CHECK(migratedRep.link.icon == R"(E:\NewTools\app.ico)");
  }

  // 8. Cross-platform Path Mapping
  {
    QList<PathRule> rules = {
        {R"(\\nas\docs)", "/Volumes/docs"},
        {R"(C:\App)", "/tmp/wine/app"},
    };
    auto m1 = mapWindowsPath(R"(\\NAS\Docs\2026\report.pdf)", rules);
    CHECK(m1.matched);
    CHECK(m1.localPath == "/Volumes/docs/2026/report.pdf");

    auto m2 = mapWindowsPath(R"(C:\App2\other.exe)", rules);
    CHECK(!m2.matched);

    auto m3 = mapWindowsPath(R"(c:\app\bin\tool.exe)", rules);
    CHECK(m3.matched);
    CHECK(m3.localPath == "/tmp/wine/app/bin/tool.exe");
  }

  // 9. Runtime i18n
  {
    installLanguage(Language::Chinese);
    CHECK(currentLanguage() == Language::Chinese);
    CHECK(trText("Inspect") != "Inspect");
    installLanguage(Language::English);
    CHECK(currentLanguage() == Language::English);
    CHECK(trText("Inspect") == "Inspect");
  }

  qInfo() << "All feature tests passed";
  return 0;
}
