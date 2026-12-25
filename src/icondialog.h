#pragma once

#include "icons.h"
#include <QDialog>

class QLabel;
class QListWidget;
class QPushButton;
class QSpinBox;

class IconBrowserDialog : public QDialog {
  Q_OBJECT
public:
  explicit IconBrowserDialog(const QString &filePath, qint32 initialIndex = 0,
                             bool allowUseInGenerate = false,
                             QWidget *parent = nullptr);

  QString selectedFile() const { return sourcePath; }
  qint32 selectedIndex() const { return currentIndex; }
  bool useInGenerateRequested() const { return useRequested; }

private:
  void loadGroups();
  void loadFramesForIndex(qint32 index);
  void showFrame(int frameRow);
  void exportCurrentPng();

  QString sourcePath;
  qint32 currentIndex = 0;
  bool useRequested = false;

  QSpinBox *indexSpin = nullptr;
  QListWidget *groupList = nullptr;
  QListWidget *frameList = nullptr;
  QLabel *previewLabel = nullptr;
  QLabel *metaLabel = nullptr;
  QPushButton *exportBtn = nullptr;
  QPushButton *useBtn = nullptr;

  QList<lnk::IconGroupInfo> groups;
  QList<lnk::IconFrame> frames;
  QImage currentImage;
};
