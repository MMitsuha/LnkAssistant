#include "mainwindow.h"
#include "icons.h"
#include "lnk.h"
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDragEnterEvent>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPushButton>
#include <QSaveFile>
#include <QShortcut>
#include <QSpinBox>
#include <QStatusBar>
#include <QTabWidget>
#include <QTreeWidget>

MainWindow::MainWindow() {
  setWindowTitle("Lnk Assistant");
  resize(880, 640);
  setAcceptDrops(true);
  tabs = new QTabWidget;
  setCentralWidget(tabs);
  tabs->addTab(inspector(), "Inspect");
  tabs->addTab(generator(), "Generate");
  menuBar()->addMenu("Help")->addAction("About Lnk Assistant", this, [this] {
    QMessageBox::about(this, "Lnk Assistant",
                       "Inspect and create Windows Shell Links (.lnk). Targets "
                       "are never launched.");
  });
  connect(tabs, &QTabWidget::currentChanged, this,
          [this] { statusBar()->clearMessage(); });
}

QWidget *MainWindow::inspector() {
  auto page = new QWidget;
  auto layout = new QVBoxLayout(page);
  auto row = new QHBoxLayout;
  source = new QLineEdit;
  source->setPlaceholderText(
      "Drop a shortcut here or enter a path and press Return");
  source->setAcceptDrops(false);
  source->setClearButtonEnabled(true);
  auto browse = new QPushButton("Open…");
  row->addWidget(source);
  row->addWidget(browse);
  layout->addLayout(row);
  auto settings = new QHBoxLayout;
  encoding = new QComboBox;
  encoding->addItem("Western (1252)", 1252);
  encoding->addItem("GBK (936)", 936);
  encoding->addItem("Big5 (950)", 950);
  encoding->addItem("Japanese (932)", 932);
  encoding->addItem("Korean (949)", 949);
  encoding->addItem("Cyrillic (1251)", 1251);
  encoding->addItem("UTF-8", 65001);
  encoding->addItem("Latin-1", 28591);
  sizeLimit = new QComboBox;
  for (int size : {16, 64, 256})
    sizeLimit->addItem(QString("%1 MiB").arg(size), size);
  settings->addWidget(new QLabel("Legacy encoding"));
  settings->addWidget(encoding);
  settings->addStretch();
  settings->addWidget(new QLabel("Read limit"));
  settings->addWidget(sizeLimit);
  layout->addLayout(settings);
  for (auto selector : {encoding, sizeLimit})
    connect(selector, &QComboBox::currentIndexChanged, this, [this] {
      if (!source->text().isEmpty())
        inspect(source->text());
    });
  tree = new QTreeWidget;
  tree->setHeaderLabels({"Field", "Value"});
  tree->setAlternatingRowColors(true);
  tree->setColumnWidth(0, 225);
  tree->header()->setStretchLastSection(false);
  tree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  tree->setUniformRowHeights(true);
  layout->addWidget(tree);
  auto copy = new QPushButton("Copy value");
  auto buttons = new QHBoxLayout;
  auto preview = new QPushButton("Preview local icon…");
  connect(preview, &QPushButton::clicked, this, &MainWindow::previewIcon);
  buttons->addWidget(preview);
  buttons->addStretch();
  buttons->addWidget(copy);
  layout->addLayout(buttons);
  connect(copy, &QPushButton::clicked, this, [this] {
    if (auto item = tree->currentItem())
      QApplication::clipboard()->setText(item->text(1));
  });
  auto shortcut = new QShortcut(QKeySequence::Copy, tree);
  shortcut->setContext(Qt::WidgetShortcut);
  connect(shortcut, &QShortcut::activated, copy, &QPushButton::click);
  connect(source, &QLineEdit::textEdited, this, [this] {
    tree->clear();
    inspectedIconIndex = 0;
    statusBar()->clearMessage();
  });
  connect(source, &QLineEdit::returnPressed, this,
          [this] { inspect(source->text()); });
  connect(browse, &QPushButton::clicked, this, [this] {
    auto path = QFileDialog::getOpenFileName(
        this, "Open shortcut", {}, "Shortcuts (*.lnk *.LNK);;All files (*)",
        nullptr, QFileDialog::DontResolveSymlinks);
    if (!path.isEmpty())
      inspect(path);
  });
  connect(new QShortcut(QKeySequence::Open, this), &QShortcut::activated,
          browse, &QPushButton::click);
  return page;
}

void MainWindow::inspect(QString path) {
  tabs->setCurrentIndex(0);
  tree->clear();
  inspectedIconIndex = 0;
  source->setText(path);
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    statusBar()->showMessage(file.errorString());
    return;
  }
  lnk::ParseOptions options{encoding->currentData().toInt(),
                            sizeLimit->currentData().toInt()};
  const int limit = options.maxMiB * 1024 * 1024;
  if (file.size() > limit) {
    statusBar()->showMessage("File exceeds the selected read limit.");
    return;
  }
  auto data = file.read(limit + 1);
  if (file.error() != QFileDevice::NoError) {
    statusBar()->showMessage(file.errorString());
    return;
  }
  try {
    auto report = lnk::parse(data, options);
    inspectedIconIndex = report.link.iconIndex;
    auto targetItem = new QTreeWidgetItem(
        tree, {"Target", report.link.target.isEmpty() ? "Unresolved"
                                                      : report.link.target});
    tree->setCurrentItem(targetItem);
    for (const auto &section : report.sections) {
      auto group = new QTreeWidgetItem(tree, {section.title});
      auto font = group->font(0);
      font.setBold(true);
      group->setFont(0, font);
      for (const auto &[label, value] : section.fields)
        if (!value.isEmpty())
          new QTreeWidgetItem(group, {label, value});
      if (group->childCount() == 0)
        delete group;
    }
    tree->expandAll();
    tree->resizeColumnToContents(1);
    statusBar()->showMessage(
        QString("Shortcut loaded · %1 bytes").arg(data.size()));
  } catch (const std::invalid_argument &e) {
    statusBar()->showMessage(e.what());
  }
}

QWidget *MainWindow::generator() {
  auto page = new QWidget;
  auto form = new QFormLayout(page);
  form->setContentsMargins(24, 24, 24, 24);
  form->setVerticalSpacing(12);
  form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
  form->addRow(
      new QLabel("Create a Windows shortcut. Only the target is required."));
  target = new QLineEdit;
  target->setObjectName("targetPath");
  target->setPlaceholderText(
      R"(C:\Docs\Report.pdf, ..\Report.pdf or \\server\share\Report.pdf)");
  form->addRow("Target", target);
  directory = new QCheckBox("Target is a folder");
  form->addRow("", directory);
  form->addRow("Description", description = new QLineEdit);
  form->addRow("Working directory", workingDir = new QLineEdit);
  form->addRow("Arguments", arguments = new QLineEdit);
  form->addRow("Icon location", icon = new QLineEdit);
  index = new QSpinBox;
  index->setRange(INT_MIN, INT_MAX);
  form->addRow("Icon index", index);
  mode = new QComboBox;
  mode->addItem("Normal", 1);
  mode->addItem("Maximized", 3);
  mode->addItem("Minimized", 7);
  form->addRow("Window", mode);
  auto hotkey = new QHBoxLayout;
  key = new QComboBox;
  key->addItem("None", 0);
  for (auto c : QString("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))
    key->addItem(QString(c), int(c.unicode()));
  for (int i = 1; i <= 24; i++)
    key->addItem("F" + QString::number(i), 111 + i);
  hotkey->addWidget(key);
  hotkey->addWidget(ctrl = new QCheckBox("Ctrl"));
  hotkey->addWidget(shift = new QCheckBox("Shift"));
  hotkey->addWidget(alt = new QCheckBox("Alt"));
  hotkey->addStretch();
  form->addRow("Hotkey", hotkey);
  auto submit = new QPushButton("Save shortcut…");
  submit->setEnabled(false);
  connect(target, &QLineEdit::textChanged, this, [submit](QString text) {
    submit->setEnabled(!text.trimmed().isEmpty());
  });
  connect(submit, &QPushButton::clicked, this, &MainWindow::save);
  form->addRow("", submit);
  return page;
}

void MainWindow::save() {
  auto code = key->currentData().toInt();
  if (code)
    code |= (shift->isChecked() << 8) | (ctrl->isChecked() << 9) |
            (alt->isChecked() << 10);
  QByteArray bytes;
  try {
    bytes = lnk::generate({target->text(), description->text(),
                           workingDir->text(), arguments->text(), icon->text(),
                           index->value(), mode->currentData().toUInt(),
                           quint16(code), directory->isChecked()});
  } catch (const std::invalid_argument &e) {
    QMessageBox::warning(this, "Cannot create shortcut", e.what());
    return;
  }
  QFileDialog dialog(this, "Save shortcut", {}, "Shortcuts (*.lnk)");
  dialog.setAcceptMode(QFileDialog::AcceptSave);
  dialog.setOption(QFileDialog::DontResolveSymlinks);
  dialog.setDefaultSuffix("lnk");
  if (!dialog.exec())
    return;
  auto path = dialog.selectedFiles().first();
  if (!path.endsWith(".lnk", Qt::CaseInsensitive)) {
    QMessageBox::warning(this, "File name", "Use the .lnk extension.");
    return;
  }
  QSaveFile output(path);
  if (!output.open(QIODevice::WriteOnly) ||
      output.write(bytes) != bytes.size() || !output.commit()) {
    QMessageBox::critical(this, "Save failed", output.errorString());
    return;
  }
  inspect(path);
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event) {
  auto urls = event->mimeData()->urls();
  if (urls.size() == 1 && urls.first().isLocalFile())
    event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event) {
  inspect(event->mimeData()->urls().first().toLocalFile());
  event->acceptProposedAction();
}

void MainWindow::previewIcon() {
  auto path = QFileDialog::getOpenFileName(
      this, "Choose a local icon source", {},
      "Icon sources (*.ico *.exe *.dll *.ICO *.EXE *.DLL)", nullptr,
      QFileDialog::DontResolveSymlinks);
  if (path.isEmpty())
    return;
  QImage image;
  QDialog dialog(this);
  dialog.setWindowTitle("Icon preview");
  auto form = new QFormLayout(&dialog);
  auto group = new QSpinBox;
  group->setRange(INT_MIN, INT_MAX);
  group->setValue(inspectedIconIndex);
  group->setEnabled(!path.endsWith(".ico", Qt::CaseInsensitive));
  form->addRow("Group index or negative ID", group);
  auto preview = new QLabel;
  preview->setMinimumSize(280, 260);
  preview->setAlignment(Qt::AlignCenter);
  form->addRow(preview);
  auto saveImage = new QPushButton("Export PNG…");
  form->addRow(saveImage);
  auto refresh = [&] {
    try {
      image = lnk::readIcon(path, group->value());
      preview->setPixmap(QPixmap::fromImage(image).scaled(
          256, 256, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    } catch (const std::invalid_argument &e) {
      image = {};
      preview->setText(e.what());
    }
    saveImage->setEnabled(!image.isNull());
  };
  group->setKeyboardTracking(false);
  connect(group, &QSpinBox::valueChanged, &dialog, refresh);
  connect(saveImage, &QPushButton::clicked, &dialog, [&] {
    auto out = QFileDialog::getSaveFileName(&dialog, "Export icon", "icon.png",
                                            "PNG (*.png)");
    if (out.isEmpty())
      return;
    QSaveFile file(out);
    if (!file.open(QIODevice::WriteOnly) || !image.save(&file, "PNG") ||
        !file.commit())
      QMessageBox::warning(&dialog, "Export failed", file.errorString());
  });
  refresh();
  dialog.exec();
}
