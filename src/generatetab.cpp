#include "generatetab.h"
#include "i18n.h"
#include "icondialog.h"
#include "urlshortcut.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStringList>
#include <QToolButton>
#include <QVBoxLayout>
#include <climits>
#include <exception>

GenerateTab::GenerateTab(QWidget *parent) : QWidget(parent) {
  auto *root = new QVBoxLayout(this);
  root->setContentsMargins(0, 0, 0, 0);
  root->setSpacing(0);

  auto *scroll = new QScrollArea(this);
  scroll->setFrameShape(QFrame::NoFrame);
  scroll->setWidgetResizable(true);

  auto *formHost = new QWidget(scroll);
  auto *form = new QFormLayout(formHost);
  form->setContentsMargins(24, 20, 24, 20);
  form->setVerticalSpacing(12);
  form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

  introLabel = new QLabel(formHost);
  introLabel->setWordWrap(true);
  form->addRow(introLabel);

  formatLabel = new QLabel(formHost);
  formatCombo = new QComboBox(formHost);
  formatCombo->addItem(QString(), 0);
  formatCombo->addItem(QString(), 1);
  formatCombo->setCurrentIndex(0);
  form->addRow(formatLabel, formatCombo);

  presetLabel = new QLabel(formHost);
  presetCombo = new QComboBox(formHost);
  for (int i = 0; i < 6; ++i)
    presetCombo->addItem(QString(), i);
  presetCombo->setCurrentIndex(0);
  form->addRow(presetLabel, presetCombo);

  targetLabel = new QLabel(formHost);
  target = new QLineEdit(formHost);
  target->setObjectName(QStringLiteral("targetPath"));
  form->addRow(targetLabel, target);

  auto *flagsRow = new QWidget(formHost);
  auto *flagsLayout = new QHBoxLayout(flagsRow);
  flagsLayout->setContentsMargins(0, 0, 0, 0);
  flagsLayout->setSpacing(16);
  directory = new QCheckBox(flagsRow);
  runAsAdmin = new QCheckBox(flagsRow);
  flagsLayout->addWidget(directory);
  flagsLayout->addWidget(runAsAdmin);
  flagsLayout->addStretch();
  form->addRow(QString(), flagsRow);

  descLabel = new QLabel(formHost);
  description = new QLineEdit(formHost);
  form->addRow(descLabel, description);

  workDirLabel = new QLabel(formHost);
  workingDir = new QLineEdit(formHost);
  form->addRow(workDirLabel, workingDir);

  argsLabel = new QLabel(formHost);
  arguments = new QLineEdit(formHost);
  form->addRow(argsLabel, arguments);

  iconLabel = new QLabel(formHost);
  auto *iconRow = new QWidget(formHost);
  auto *iconLayout = new QHBoxLayout(iconRow);
  iconLayout->setContentsMargins(0, 0, 0, 0);
  iconLayout->setSpacing(6);
  icon = new QLineEdit(iconRow);
  browseIconBtn = new QToolButton(iconRow);
  iconLayout->addWidget(icon, 1);
  iconLayout->addWidget(browseIconBtn);
  form->addRow(iconLabel, iconRow);

  indexLabel = new QLabel(formHost);
  index = new QSpinBox(formHost);
  index->setRange(INT_MIN, INT_MAX);
  form->addRow(indexLabel, index);

  modeLabel = new QLabel(formHost);
  mode = new QComboBox(formHost);
  mode->addItem(QString(), 1);
  mode->addItem(QString(), 3);
  mode->addItem(QString(), 7);
  form->addRow(modeLabel, mode);

  hotkeyLabel = new QLabel(formHost);
  auto *hotkeyRow = new QWidget(formHost);
  auto *hotkeyLayout = new QHBoxLayout(hotkeyRow);
  hotkeyLayout->setContentsMargins(0, 0, 0, 0);
  hotkeyLayout->setSpacing(10);
  key = new QComboBox(hotkeyRow);
  key->addItem(QString(), 0);
  for (QChar c : QStringLiteral("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))
    key->addItem(QString(c), int(c.unicode()));
  for (int i = 1; i <= 24; ++i)
    key->addItem(QStringLiteral("F%1").arg(i), 111 + i);
  ctrl = new QCheckBox(hotkeyRow);
  shift = new QCheckBox(hotkeyRow);
  alt = new QCheckBox(hotkeyRow);
  hotkeyLayout->addWidget(key);
  hotkeyLayout->addWidget(ctrl);
  hotkeyLayout->addWidget(shift);
  hotkeyLayout->addWidget(alt);
  hotkeyLayout->addStretch();
  form->addRow(hotkeyLabel, hotkeyRow);

  cmdPreviewLabel = new QLabel(formHost);
  auto *cmdRow = new QWidget(formHost);
  auto *cmdLayout = new QHBoxLayout(cmdRow);
  cmdLayout->setContentsMargins(0, 0, 0, 0);
  cmdLayout->setSpacing(6);
  cmdPreview = new QLineEdit(cmdRow);
  cmdPreview->setReadOnly(true);
  cmdPreview->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
  copyCmdBtn = new QToolButton(cmdRow);
  copyCmdBtn->setEnabled(false);
  cmdLayout->addWidget(cmdPreview, 1);
  cmdLayout->addWidget(copyCmdBtn);
  form->addRow(cmdPreviewLabel, cmdRow);

  // Kept as the only QPushButton inside GenerateTab for WindowTests.
  submit = new QPushButton(formHost);
  submit->setEnabled(false);
  form->addRow(QString(), submit);

  scroll->setWidget(formHost);
  root->addWidget(scroll, 1);

  connect(formatCombo, &QComboBox::currentIndexChanged, this,
          [this](int) { updateFormatUi(); });
  connect(presetCombo, &QComboBox::currentIndexChanged, this,
          &GenerateTab::applyPreset);

  connect(target, &QLineEdit::textChanged, this, [this](const QString &text) {
    submit->setEnabled(!text.trimmed().isEmpty());
    updateCommandPreview();
  });
  connect(arguments, &QLineEdit::textChanged, this,
          &GenerateTab::updateCommandPreview);
  connect(workingDir, &QLineEdit::textChanged, this,
          &GenerateTab::updateCommandPreview);
  connect(runAsAdmin, &QCheckBox::toggled, this,
          &GenerateTab::updateCommandPreview);
  connect(mode, &QComboBox::currentIndexChanged, this,
          [this](int) { updateCommandPreview(); });

  connect(browseIconBtn, &QToolButton::clicked, this,
          &GenerateTab::browseIcon);
  connect(copyCmdBtn, &QToolButton::clicked, this, [this] {
    const bool isUrl = formatCombo->currentIndex() == 1;
    QString text;
    if (isUrl) {
      text = target->text().trimmed();
    } else {
      lnk::Shortcut s;
      s.target = target->text();
      s.workingDir = workingDir->text();
      s.arguments = arguments->text();
      s.show = mode->currentData().toUInt();
      s.directory = directory->isChecked();
      s.runAsAdmin = runAsAdmin->isChecked();
      text = lnk::effectiveCommand(s);
    }
    if (!text.isEmpty())
      QApplication::clipboard()->setText(text);
  });
  connect(submit, &QPushButton::clicked, this, &GenerateTab::save);

  retranslateUi();
}

void GenerateTab::loadShortcut(const lnk::Shortcut &shortcut) {
  {
    QSignalBlocker blockFormat(formatCombo);
    formatCombo->setCurrentIndex(0);
  }
  {
    QSignalBlocker blockPreset(presetCombo);
    presetCombo->setCurrentIndex(0);
  }
  updateFormatUi();

  target->setText(shortcut.target);
  directory->setChecked(shortcut.directory);
  runAsAdmin->setChecked(shortcut.runAsAdmin);
  description->setText(shortcut.description);
  workingDir->setText(shortcut.workingDir);
  arguments->setText(shortcut.arguments);
  icon->setText(shortcut.icon);
  index->setValue(shortcut.iconIndex);

  const int modeIdx = mode->findData(shortcut.show);
  mode->setCurrentIndex(modeIdx >= 0 ? modeIdx : 0);

  const int vk = int(shortcut.hotKey & 0xFFu);
  const int keyIdx = key->findData(vk);
  key->setCurrentIndex(keyIdx >= 0 ? keyIdx : 0);
  const bool hasKey = keyIdx > 0;
  shift->setChecked(hasKey && (shortcut.hotKey & 0x0100u) != 0);
  ctrl->setChecked(hasKey && (shortcut.hotKey & 0x0200u) != 0);
  alt->setChecked(hasKey && (shortcut.hotKey & 0x0400u) != 0);

  submit->setEnabled(!target->text().trimmed().isEmpty());
  updateCommandPreview();
}

void GenerateTab::setIconSelection(const QString &iconPath, qint32 iconIndex) {
  icon->setText(iconPath);
  index->setValue(iconIndex);
}

void GenerateTab::retranslateUi() {
  formatLabel->setText(lnk::trText("Format"));
  formatCombo->setItemText(0, lnk::trText("Windows Shortcut (.lnk)"));
  formatCombo->setItemText(1, lnk::trText("Internet Shortcut (.url)"));

  presetLabel->setText(lnk::trText("Preset"));
  presetCombo->setItemText(0, lnk::trText("Custom"));
  presetCombo->setItemText(1, lnk::trText("PowerShell Script Runner"));
  presetCombo->setItemText(2, lnk::trText("Admin Terminal"));
  presetCombo->setItemText(3, lnk::trText("Portable Relative App"));
  presetCombo->setItemText(4, lnk::trText("Network Share Folder"));
  presetCombo->setItemText(5, lnk::trText("Browser Profile"));

  directory->setText(lnk::trText("Target is a folder"));
  runAsAdmin->setText(lnk::trText("Run as administrator"));
  descLabel->setText(lnk::trText("Description"));
  workDirLabel->setText(lnk::trText("Working directory"));
  argsLabel->setText(lnk::trText("Arguments"));
  iconLabel->setText(lnk::trText("Icon location"));
  browseIconBtn->setText(lnk::trText("Browse icon…"));
  browseIconBtn->setToolTip(lnk::trText("Choose a local icon source"));
  indexLabel->setText(lnk::trText("Icon index"));

  modeLabel->setText(lnk::trText("Window"));
  mode->setItemText(0, lnk::trText("Normal"));
  mode->setItemText(1, lnk::trText("Maximized"));
  mode->setItemText(2, lnk::trText("Minimized"));

  hotkeyLabel->setText(lnk::trText("Hotkey"));
  key->setItemText(0, lnk::trText("None"));
  ctrl->setText(QStringLiteral("Ctrl"));
  shift->setText(QStringLiteral("Shift"));
  alt->setText(QStringLiteral("Alt"));

  cmdPreviewLabel->setText(lnk::trText("Live command preview"));
  cmdPreview->setPlaceholderText(lnk::trText("Effective command"));
  copyCmdBtn->setText(lnk::trText("Copy command"));
  copyCmdBtn->setToolTip(lnk::trText("Copy command"));

  submit->setText(lnk::trText("Save shortcut…"));
  updateFormatUi();
}

void GenerateTab::applyPreset(int presetIndex) {
  if (presetIndex <= 0)
    return;

  if (formatCombo->currentIndex() != 0) {
    QSignalBlocker block(formatCombo);
    formatCombo->setCurrentIndex(0);
    updateFormatUi();
  }

  auto resetCommon = [this] {
    directory->setChecked(false);
    runAsAdmin->setChecked(false);
    description->clear();
    workingDir->clear();
    arguments->clear();
    icon->clear();
    index->setValue(0);
    mode->setCurrentIndex(0);
    key->setCurrentIndex(0);
    ctrl->setChecked(false);
    shift->setChecked(false);
    alt->setChecked(false);
  };

  resetCommon();

  switch (presetIndex) {
  case 1: // PowerShell Script Runner
    target->setText(QStringLiteral(
        R"(%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe)"));
    arguments->setText(QStringLiteral(
        R"(-NoExit -ExecutionPolicy Bypass -File "script.ps1")"));
    workingDir->setText(QStringLiteral("%USERPROFILE%"));
    description->setText(QStringLiteral("PowerShell Script"));
    break;
  case 2: // Admin Terminal
    target->setText(QStringLiteral(R"(%SystemRoot%\System32\cmd.exe)"));
    workingDir->setText(QStringLiteral("%USERPROFILE%"));
    description->setText(QStringLiteral("Administrator Command Prompt"));
    runAsAdmin->setChecked(true);
    break;
  case 3: // Portable Relative App
    target->setText(QStringLiteral(R"(.\app\MyApp.exe)"));
    workingDir->setText(QStringLiteral("."));
    description->setText(QStringLiteral("Portable Application"));
    break;
  case 4: // Network Share Folder
    target->setText(QStringLiteral(R"(\\server\share\Docs)"));
    directory->setChecked(true);
    description->setText(QStringLiteral("Shared Folder"));
    break;
  case 5: // Browser Profile
    target->setText(QStringLiteral(
        R"(C:\Program Files\Google\Chrome\Application\chrome.exe)"));
    arguments->setText(QStringLiteral(R"(--profile-directory="Profile 1")"));
    description->setText(QStringLiteral("Chrome Profile"));
    break;
  default:
    return;
  }

  updateCommandPreview();
}

void GenerateTab::updateFormatUi() {
  const bool isUrl = formatCombo->currentIndex() == 1;
  if (auto *form = findChild<QFormLayout *>()) {
    form->setRowVisible(presetCombo, !isUrl);
    form->setRowVisible(directory->parentWidget(), !isUrl);
    form->setRowVisible(description, !isUrl);
    form->setRowVisible(arguments, !isUrl);
    form->setRowVisible(mode, !isUrl);
  }

  introLabel->setText(
      isUrl ? lnk::trText(
                  "Create a Windows shortcut (.lnk) or Internet shortcut (.url).")
            : lnk::trText(
                  "Create a Windows shortcut. Only the target is required."));
  targetLabel->setText(isUrl ? lnk::trText("URL") : lnk::trText("Target"));
  target->setPlaceholderText(
      isUrl
          ? QStringLiteral("https://example.com")
          : lnk::trText(
                R"(C:\Docs\Report.pdf, %SystemRoot%\..., ..\Report.pdf or \\server\share\Report.pdf)"));
  updateCommandPreview();
}

void GenerateTab::updateCommandPreview() {
  const bool isUrl = formatCombo->currentIndex() == 1;
  const QString trimmedTarget = target->text().trimmed();
  if (trimmedTarget.isEmpty()) {
    cmdPreview->clear();
    copyCmdBtn->setEnabled(false);
    return;
  }

  if (isUrl) {
    QString preview = trimmedTarget;
    const QString cwd = workingDir->text().trimmed();
    if (!cwd.isEmpty())
      preview += QStringLiteral("  [cwd: %1]").arg(cwd);
    cmdPreview->setText(preview);
    copyCmdBtn->setEnabled(true);
    return;
  }

  lnk::Shortcut s;
  s.target = target->text();
  s.workingDir = workingDir->text();
  s.arguments = arguments->text();
  s.show = mode->currentData().toUInt();
  s.directory = directory->isChecked();
  s.runAsAdmin = runAsAdmin->isChecked();

  const QString cmd = lnk::effectiveCommand(s);
  QStringList badges;
  if (s.runAsAdmin)
    badges << lnk::trText("Run as administrator");
  if (s.show == 3)
    badges << lnk::trText("Maximized");
  else if (s.show == 7)
    badges << lnk::trText("Minimized");
  const QString cwd = s.workingDir.trimmed();
  if (!cwd.isEmpty() && !cmd.contains(cwd))
    badges << QStringLiteral("cwd: %1").arg(cwd);

  QString display = cmd;
  if (!badges.isEmpty()) {
    display += QStringLiteral("  [") + badges.join(QStringLiteral(" · ")) +
               QStringLiteral("]");
  }
  cmdPreview->setText(display);
  copyCmdBtn->setEnabled(!cmd.isEmpty());
}

void GenerateTab::browseIcon() {
  QString startDir;
  const QString existing = icon->text().trimmed();
  if (!existing.isEmpty()) {
    QFileInfo info(existing);
    if (info.exists())
      startDir = info.isDir() ? info.absoluteFilePath() : info.absolutePath();
  }

  const QString filter =
      QStringLiteral("%1 (*.ico *.exe *.dll *.ICO *.EXE *.DLL);;%2 (*)")
          .arg(lnk::trText("Icon sources"), lnk::trText("All files"));
  const QString path = QFileDialog::getOpenFileName(
      this, lnk::trText("Choose a local icon source"), startDir, filter,
      nullptr, QFileDialog::DontResolveSymlinks);
  if (path.isEmpty())
    return;

  IconBrowserDialog dialog(path, index->value(), true, this);
  if (dialog.exec() == QDialog::Accepted && dialog.useInGenerateRequested()) {
    setIconSelection(dialog.selectedFile(), dialog.selectedIndex());
  }
}

void GenerateTab::save() {
  const bool isUrl = formatCombo->currentIndex() == 1;
  int code = key->currentData().toInt();
  if (code) {
    code |= (shift->isChecked() << 8) | (ctrl->isChecked() << 9) |
            (alt->isChecked() << 10);
  }

  QByteArray bytes;
  try {
    if (isUrl) {
      lnk::UrlShortcut urlShortcut;
      urlShortcut.url = target->text().trimmed();
      urlShortcut.iconFile = icon->text().trimmed();
      urlShortcut.iconIndex = index->value();
      urlShortcut.workingDir = workingDir->text().trimmed();
      urlShortcut.hotKey = quint16(code);
      bytes = lnk::generateUrl(urlShortcut);
    } else {
      lnk::Shortcut shortcut;
      shortcut.target = target->text();
      shortcut.description = description->text();
      shortcut.workingDir = workingDir->text();
      shortcut.arguments = arguments->text();
      shortcut.icon = icon->text();
      shortcut.iconIndex = index->value();
      shortcut.show = mode->currentData().toUInt();
      shortcut.hotKey = quint16(code);
      shortcut.directory = directory->isChecked();
      shortcut.runAsAdmin = runAsAdmin->isChecked();
      bytes = lnk::generate(shortcut);
    }
  } catch (const std::exception &e) {
    QMessageBox::warning(this, lnk::trText("Cannot create shortcut"),
                         QString::fromUtf8(e.what()));
    return;
  }

  const QString ext = isUrl ? QStringLiteral("url") : QStringLiteral("lnk");
  const QString suffix = QStringLiteral(".") + ext;
  const QString filter =
      isUrl
          ? QStringLiteral("%1 (*.url)").arg(lnk::trText("Internet Shortcuts"))
          : QStringLiteral("%1 (*.lnk)").arg(lnk::trText("Shortcuts"));

  QFileDialog dialog(this, lnk::trText("Save shortcut"), {}, filter);
  dialog.setAcceptMode(QFileDialog::AcceptSave);
  dialog.setOption(QFileDialog::DontResolveSymlinks);
  dialog.setDefaultSuffix(ext);
  if (!dialog.exec())
    return;
  const auto files = dialog.selectedFiles();
  if (files.isEmpty())
    return;
  const QString path = files.first();
  if (!path.endsWith(suffix, Qt::CaseInsensitive)) {
    QMessageBox::warning(this, lnk::trText("File name"),
                         isUrl ? lnk::trText("Use the .url extension.")
                               : lnk::trText("Use the .lnk extension."));
    return;
  }

  QSaveFile output(path);
  if (!output.open(QIODevice::WriteOnly) ||
      output.write(bytes) != bytes.size() || !output.commit()) {
    QMessageBox::critical(this, lnk::trText("Save failed"),
                          output.errorString());
    return;
  }
  emit savedShortcut(path);
}
