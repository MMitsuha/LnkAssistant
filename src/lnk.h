#pragma once

#include <QByteArray>
#include <QStringList>
#include <stdexcept>

namespace lnk {
struct Shortcut {
  QString target, description, workingDir, arguments, icon;
  qint32 iconIndex = 0;
  quint32 show = 1;
  quint16 hotKey = 0;
  bool directory = false;
};

struct Section {
  QString title;
  QList<QPair<QString, QString>> fields;

  void add(QString name, QString value) { fields.append({name, value}); }
};

struct Report {
  Shortcut link;
  QList<Section> sections;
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
} // namespace lnk
