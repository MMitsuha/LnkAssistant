#pragma once

#include "pathmap.h"
#include <QDialog>

class QTableWidget;

class PathMapDialog : public QDialog {
  Q_OBJECT
public:
  explicit PathMapDialog(QWidget *parent = nullptr);
  QList<lnk::PathRule> rules() const;

private:
  void addRow(const QString &winPrefix = {}, const QString &localPrefix = {});
  QTableWidget *table = nullptr;
};
