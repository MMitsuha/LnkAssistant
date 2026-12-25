#pragma once

#include <QByteArray>
#include <QList>
#include <QPair>
#include <QStringList>
#include <stdexcept>

namespace lnk {

struct ByteSpan {
  qsizetype offset = -1;
  qsizetype length = 0;

  bool valid() const { return offset >= 0 && length > 0; }
  bool contains(qsizetype pos) const {
    return valid() && pos >= offset && pos < offset + length;
  }
};

struct Shortcut {
  QString target, description, workingDir, arguments, icon;
  qint32 iconIndex = 0;
  quint32 show = 1;
  quint16 hotKey = 0;
  bool directory = false;
  bool runAsAdmin = false;
};

struct Section {
  QString title;
  QList<QPair<QString, QString>> fields;
  QList<ByteSpan> spans;
  ByteSpan span;

  void add(QString name, QString value, ByteSpan byteSpan = {}) {
    fields.append({std::move(name), std::move(value)});
    spans.append(byteSpan);
  }
};

struct TargetSources {
  QString linkInfo;
  QString idList;
  QString relativePath;
  QString envTarget;
  QString envIcon;
};

struct LegacyCandidate {
  int codePage = 1252;
  QString label;
  QString preview;
  int score = 0;
};

struct TrackerInfo {
  QString machineId;
  QString droidVolume;
  QString droidObject;
  QString birthVolume;
  QString birthObject;
  QString macAddress;
  QString birthMacAddress;
  QString createdUtc;
  QString birthCreatedUtc;
  int clockSequence = -1;
  bool valid = false;
};

struct Report {
  Shortcut link;
  QList<Section> sections;
  quint32 flags = 0;
  quint32 attributes = 0;
  quint32 targetSize = 0;
  QString createdUtc;
  QString accessedUtc;
  QString modifiedUtc;
  QString fileSha256;
  qsizetype fileSize = 0;
  qsizetype trailingOffset = -1;
  qsizetype trailingSize = 0;
  QString overlayMagic;
  QString overlaySha256;
  TargetSources sources;
  TrackerInfo tracker;
  QList<LegacyCandidate> legacyCandidates;
  bool hasLegacyNonAscii = false;
};

inline const QByteArray signature =
    QByteArray::fromHex("4c0000000114020000000000c000000000000046");

struct ParseOptions {
  int codePage = 1252;
  int maxMiB = 16;
};

// Invalid input raises std::invalid_argument. Neither operation accesses the
// target.
Report parse(QByteArrayView data, ParseOptions options = {});
QByteArray generate(Shortcut link);

QString effectiveCommand(const Shortcut &link);
bool hasEnvVar(const QString &path);
QString formatHotKey(quint16 code);
quint16 parseHotKey(const QString &text);
QList<LegacyCandidate> detectLegacyEncodings(const QList<QByteArray> &samples);

} // namespace lnk
