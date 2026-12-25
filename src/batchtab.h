#pragma once

#include "batch.h"
#include <QWidget>

class QCheckBox;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

class BatchTab : public QWidget {
  Q_OBJECT
public:
  explicit BatchTab(QWidget *parent = nullptr);

  void scanPaths(const QStringList &paths);
  void retranslateUi();

signals:
  void openFileRequested(const QString &path);
  void statusMessage(const QString &message);

private:
  void populateTable();
  void applyFilter(const QString &text);
  void exportAs(const QString &format);
  void previewMigrationChanges();
  void applyMigrationChanges();

  QPushButton *scanFolderBtn = nullptr;
  QPushButton *addFilesBtn = nullptr;
  QPushButton *clearBtn = nullptr;
  QCheckBox *recursiveCheck = nullptr;
  QLineEdit *filterEdit = nullptr;
  QPushButton *exportJsonBtn = nullptr;
  QPushButton *exportCsvBtn = nullptr;
  QPushButton *exportMdBtn = nullptr;

  QTableWidget *table = nullptr;
  QLabel *summaryLabel = nullptr;

  QGroupBox *migrateBox = nullptr;
  QLineEdit *findEdit = nullptr;
  QLineEdit *replaceEdit = nullptr;
  QPushButton *previewMigrateBtn = nullptr;
  QPushButton *applyMigrateBtn = nullptr;
  QLabel *migrateSummary = nullptr;

  QList<lnk::BatchItem> items;
  QList<lnk::MigrationChange> pendingChanges;
};
