#pragma once

#include "lnk.h"
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QToolButton;

class GenerateTab : public QWidget {
  Q_OBJECT
public:
  explicit GenerateTab(QWidget *parent = nullptr);

  void loadShortcut(const lnk::Shortcut &shortcut);
  void setIconSelection(const QString &iconPath, qint32 iconIndex);
  void retranslateUi();

signals:
  void savedShortcut(const QString &path);

private:
  void applyPreset(int presetIndex);
  void updateFormatUi();
  void updateCommandPreview();
  void browseIcon();
  void save();

  QLabel *introLabel = nullptr;
  QLabel *formatLabel = nullptr;
  QComboBox *formatCombo = nullptr;
  QLabel *presetLabel = nullptr;
  QComboBox *presetCombo = nullptr;

  QLabel *targetLabel = nullptr;
  QLineEdit *target = nullptr;
  QCheckBox *directory = nullptr;
  QCheckBox *runAsAdmin = nullptr;
  QLabel *descLabel = nullptr;
  QLineEdit *description = nullptr;
  QLabel *workDirLabel = nullptr;
  QLineEdit *workingDir = nullptr;
  QLabel *argsLabel = nullptr;
  QLineEdit *arguments = nullptr;
  QLabel *iconLabel = nullptr;
  QLineEdit *icon = nullptr;
  QToolButton *browseIconBtn = nullptr;
  QLabel *indexLabel = nullptr;
  QSpinBox *index = nullptr;
  QLabel *modeLabel = nullptr;
  QComboBox *mode = nullptr;
  QLabel *hotkeyLabel = nullptr;
  QComboBox *key = nullptr;
  QCheckBox *ctrl = nullptr;
  QCheckBox *shift = nullptr;
  QCheckBox *alt = nullptr;
  QLabel *cmdPreviewLabel = nullptr;
  QLineEdit *cmdPreview = nullptr;
  QToolButton *copyCmdBtn = nullptr;

  // Kept as the first/only QPushButton in GenerateTab for WindowTests compatibility.
  QPushButton *submit = nullptr;
};
