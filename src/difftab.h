#pragma once

#include "diff.h"
#include <QWidget>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

class DiffTab : public QWidget {
  Q_OBJECT
public:
  explicit DiffTab(QWidget *parent = nullptr);

  void compareFiles(const QString &leftPath, const QString &rightPath);
  void retranslateUi();

signals:
  void statusMessage(const QString &message);

private:
  void runDiff();
  void populateTable();
  void exportDiff();

  QLineEdit *leftEdit = nullptr;
  QPushButton *leftBrowse = nullptr;
  QLineEdit *rightEdit = nullptr;
  QPushButton *rightBrowse = nullptr;
  QPushButton *compareBtn = nullptr;
  QCheckBox *onlyDiffCheck = nullptr;
  QPushButton *exportBtn = nullptr;
  QLabel *summaryLabel = nullptr;
  QTableWidget *table = nullptr;

  lnk::DiffReport currentDiff;
  bool hasDiff = false;
};
