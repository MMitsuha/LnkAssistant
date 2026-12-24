#include "lnk.h"
#include <QDebug>
#include <QFile>
#include <QtEndian>

using namespace lnk;

void check(bool ok) {
  if (!ok)
    qFatal("Check failed");
}

template <class F> void rejected(F f) {
  try {
    f();
  } catch (const std::invalid_argument &) {
    return;
  }
  qFatal("Expected invalid input");
}

int main(int argc, char **argv) {
  for (QString path :
       {QStringLiteral("C:\\文档\\📁.txt"), QStringLiteral("..\\file.txt"),
        QStringLiteral("\\\\server\\共享\\子目录\\file.txt"),
        QStringLiteral("\\\\host\\share")}) {
    Shortcut input{path,        QStringLiteral("Example 示例"),
                   "C:\\Docs",  "one two",
                   "icons.dll", -42,
                   7,           0x641,
                   true};
    auto bytes = generate(input);
    auto result = parse(bytes).link;
    check(result.target == path && result.description == input.description &&
          result.workingDir == input.workingDir && result.icon == input.icon &&
          result.arguments == input.arguments && result.iconIndex == -42 &&
          result.show == 7 && result.hotKey == 0x641 && result.directory);
    for (int i = 0; i < bytes.size(); i++)
      rejected([&] { parse(QByteArrayView(bytes).first(i)); });
    bytes[4] = 0;
    rejected([&] { parse(bytes); });
  }
  QByteArray header =
      QByteArray::fromHex("4c0000000114020000000000c000000000000046");
  header.resize(76, 0);
  // Minimal Unicode relative link, assembled independently of the writer.
  auto expected = header;
  expected[20] = char(0x88);
  expected[24] = char(0x80);
  expected[60] = 1;
  expected += QByteArray::fromHex("050061002e0074007800740000000000");
  check(generate({"a.txt"}) == expected);
  header[20] = 12;
  auto sample =
      header +
      QByteArray::fromHex(
          "0400436166e90500612e7478740c000000040000a0e9fd000000000000");
  auto report = parse(sample);
  check(report.link.description == QStringLiteral("Café") &&
        report.link.target == "a.txt");
  check(report.sections.last().fields.last().second == "65001");
  header[20] = 4;
  for (const auto &[cp, hex] : QList<QPair<int, QByteArray>>{
           {936, "d6d0cec4"}, {950, "a4a4a4e5"}, {932, "928695b6"}}) {
    auto chinese = header + QByteArray::fromHex("0400" + hex + "00000000");
    check(parse(chinese, {cp}).link.description == QStringLiteral("中文"));
  }
  for (auto cp : {1251, 1252, 949, 65001, 28591})
    check(parse(sample, {cp}).link.target == "a.txt");
  auto large = sample;
  large.resize(16 * 1024 * 1024 + 1, 0);
  rejected([&] { parse(large); });
  check(parse(large, {1252, 64}).link.target == "a.txt");
  header[20] = 1;
  check(parse(header + QByteArray::fromHex("0800060021433a00000000000000"))
            .link.target == "C:");
  rejected(
      [&] { parse(header + QByteArray::fromHex("04000100000000000000")); });
  header[20] = 2;
  // ANSI LinkInfo with a 28-byte header, volume, local base and suffix.
  auto legacy =
      header + QByteArray::fromHex(
                   "3b0000001c000000010000001c0000002d0000000000000035000000"
                   "1100000003000000785634121000000000"
                   "433a5c446f637300612e7478740000000000");
  check(parse(legacy).link.target == R"(C:\Docs\a.txt)");
  header[20] = 0;
  // SerializedPropertyStore with an AppUserModel.ID string.
  auto properties =
      header +
      QByteArray::fromHex("41000000090000a03500000031535053"
                          "55284c9f799f394ba8d0e1d42de1d5f3"
                          "1900000005000000001f000000040000004100700070000000"
                          "000000000000000000000000");
  auto field = parse(properties).sections.last().fields.last();
  check(field.first == "AppUserModel.ID" && field.second == "App");
  auto vector = properties;
  vector.replace(76 + 8 + 24 + 9, 16,
                 QByteArray::fromHex("1f100000010000000200000041000000"));
  check(parse(vector).sections.last().fields.last().second == "A");
  properties[76 + 8 + 24] = char(0xff);
  rejected([&] { parse(properties); });
  auto env = header + QByteArray::fromHex("14030000010000a0");
  env += "%TEMP%";
  env.resize(76 + 788 + 4, 0);
  check(parse(env).link.target == "%TEMP%");
  auto local = generate({"C:\\file"});
  check((local[20] & 3) == 3);
  int infoOffset = 78 + qFromLittleEndian<quint16>(local.constData() + 76);
  auto itemsOnly = local.left(infoOffset);
  itemsOnly[20] = char(0x81);
  itemsOnly.append(4, '\0');
  check(parse(itemsOnly).link.target == "C:\\file");
  local.replace(infoOffset + 28, 4, QByteArray(4, char(255)));
  rejected([&] { parse(local); });
  rejected([] { generate({""}); });
  rejected([] { generate({"\\\\server"}); });
  rejected([] { generate({"C:foo"}); });
  rejected([] { generate({"a", QString(65536, 'x')}); });
  if (argc == 3) {
    QFile file(QString::fromLocal8Bit(argv[2]));
    if (QByteArray(argv[1]) == "--write-fixture") {
      auto bytes = generate({R"(C:\Windows\System32\notepad.exe)",
                             "Interop test", R"(C:\Windows)", "example.txt"});
      check(file.open(QIODevice::WriteOnly) &&
            file.write(bytes) == bytes.size());
    } else if (QByteArray(argv[1]) == "--read-fixture") {
      check(file.open(QIODevice::ReadOnly));
      auto link = parse(file.readAll()).link;
      check(link.description == "Windows fixture" &&
            link.arguments == "example.txt");
      check(link.target.endsWith("notepad.exe", Qt::CaseInsensitive));
    } else
      qFatal("Unknown fixture mode");
  }
  qInfo() << "Shortcut codec tests passed";
}
