#pragma once
#include <QMainWindow>

class QTabWidget;
class QLineEdit;
class QTreeWidget;
class QComboBox;
class QSpinBox;
class QCheckBox;

class MainWindow : public QMainWindow {
public:
  MainWindow();
  void inspect(QString path);

private:
  void dragEnterEvent(QDragEnterEvent *) override;
  void dropEvent(QDropEvent *) override;
  QWidget *inspector();
  QWidget *generator();
  void save();
  void previewIcon();
  QComboBox *encoding, *sizeLimit;
  qint32 inspectedIconIndex = 0;

  QTabWidget *tabs;
  QTreeWidget *tree;
  QLineEdit *source, *target, *description, *workingDir, *arguments, *icon;
  QComboBox *mode, *key;
  QCheckBox *directory, *ctrl, *shift, *alt;
  QSpinBox *index;
};
