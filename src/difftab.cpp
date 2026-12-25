#include "difftab.h"
#include "export.h"
#include "i18n.h"
#include "lnk.h"
#include "urlshortcut.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QColor>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QTableWidget>
#include <QVBoxLayout>
#include <exception>
#include <optional>

namespace {

constexpr int kColSection = 0;
constexpr int kColField = 1;
constexpr int kColLeft = 2;
constexpr int kColRight = 3;
constexpr int kColStatus = 4;
constexpr int kColumnCount = 5;

std::optional<lnk::Report> loadReportFromFile(const QString &path,
                                              QString &errorOut) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    errorOut = QString("%1: %2").arg(path, file.errorString());
    return std::nullopt;
  }

  constexpr qint64 kMaxBytes = 64LL * 1024 * 1024;
  if (file.size() > kMaxBytes) {
    errorOut = QString("%1: %2")
                   .arg(path, lnk::trText("File exceeds the 64 MiB limit."));
    return std::nullopt;
  }

  const QByteArray bytes = file.readAll();
  if (file.error() != QFileDevice::NoError) {
    errorOut = QString("%1: %2").arg(path, file.errorString());
    return std::nullopt;
  }

  try {
    if (lnk::isUrlFile(path))
      return lnk::urlToReport(lnk::parseUrl(bytes));
    return lnk::parse(bytes);
  } catch (const std::exception &e) {
    errorOut = QString("%1: %2").arg(path, QString::fromUtf8(e.what()));
    return std::nullopt;
  }
}

QString diffStatusText(lnk::DiffKind kind) {
  switch (kind) {
  case lnk::DiffKind::Added:
    return lnk::trText("Added");
  case lnk::DiffKind::Removed:
    return lnk::trText("Removed");
  case lnk::DiffKind::Changed:
    return lnk::trText("Changed");
  case lnk::DiffKind::Unchanged:
    return lnk::trText("Unchanged");
  }
  return {};
}

QString formatDiffSummary(const lnk::DiffReport &diff) {
  const bool hashMatch =
      !diff.leftSha256.isEmpty() && diff.leftSha256 == diff.rightSha256;
  const QString hashText = hashMatch ? lnk::trText("SHA-256 match")
                                     : lnk::trText("SHA-256 differ");
  return QString("%1: %2 B / %3: %4 B  ·  %5  ·  +%6 %7 / -%8 %9 / ~%10 %11")
      .arg(diff.leftLabel)
      .arg(diff.leftSize)
      .arg(diff.rightLabel)
      .arg(diff.rightSize)
      .arg(hashText)
      .arg(diff.addedCount)
      .arg(lnk::trText("Added"))
      .arg(diff.removedCount)
      .arg(lnk::trText("Removed"))
      .arg(diff.changedCount)
      .arg(lnk::trText("Changed"));
}

} // namespace

DiffTab::DiffTab(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);

  // Top file pickers
  auto *pickers = new QGridLayout;
  auto *leftLabel = new QLabel(this);
  leftLabel->setObjectName("leftFileLabel");
  leftEdit = new QLineEdit(this);
  leftEdit->setClearButtonEnabled(true);
  leftEdit->setAcceptDrops(false);
  leftBrowse = new QPushButton(this);

  auto *rightLabel = new QLabel(this);
  rightLabel->setObjectName("rightFileLabel");
  rightEdit = new QLineEdit(this);
  rightEdit->setClearButtonEnabled(true);
  rightEdit->setAcceptDrops(false);
  rightBrowse = new QPushButton(this);

  pickers->addWidget(leftLabel, 0, 0);
  pickers->addWidget(leftEdit, 0, 1);
  pickers->addWidget(leftBrowse, 0, 2);
  pickers->addWidget(rightLabel, 1, 0);
  pickers->addWidget(rightEdit, 1, 1);
  pickers->addWidget(rightBrowse, 1, 2);
  pickers->setColumnStretch(1, 1);
  layout->addLayout(pickers);

  // Controls row
  auto *controls = new QHBoxLayout;
  compareBtn = new QPushButton(this);
  onlyDiffCheck = new QCheckBox(this);
  onlyDiffCheck->setChecked(false);
  exportBtn = new QPushButton(this);
  exportBtn->setEnabled(false);

  controls->addWidget(compareBtn);
  controls->addWidget(onlyDiffCheck);
  controls->addStretch();
  controls->addWidget(exportBtn);
  layout->addLayout(controls);

  // Summary
  summaryLabel = new QLabel(this);
  summaryLabel->setWordWrap(true);
  summaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
  layout->addWidget(summaryLabel);

  // Table (QTableWidget — never QTreeWidget)
  table = new QTableWidget(0, kColumnCount, this);
  table->setAlternatingRowColors(true);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table->verticalHeader()->setVisible(false);
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
  table->horizontalHeader()->setStretchLastSection(true);
  table->setColumnWidth(kColSection, 150);
  table->setColumnWidth(kColField, 160);
  table->setColumnWidth(kColLeft, 260);
  table->setColumnWidth(kColRight, 260);
  layout->addWidget(table, 1);

  // Connections
  auto browseFile = [this](QLineEdit *targetEdit) {
    const QString path = QFileDialog::getOpenFileName(
        this, lnk::trText("Choose shortcut file"), {},
        lnk::trText("Shortcuts (*.lnk *.LNK *.url *.URL);;All files (*)"),
        nullptr, QFileDialog::DontResolveSymlinks);
    if (path.isEmpty())
      return;
    targetEdit->setText(path);
    if (!leftEdit->text().trimmed().isEmpty() &&
        !rightEdit->text().trimmed().isEmpty()) {
      runDiff();
    }
  };

  connect(leftBrowse, &QPushButton::clicked, this,
          [browseFile, this] { browseFile(leftEdit); });
  connect(rightBrowse, &QPushButton::clicked, this,
          [browseFile, this] { browseFile(rightEdit); });
  connect(leftEdit, &QLineEdit::returnPressed, this, &DiffTab::runDiff);
  connect(rightEdit, &QLineEdit::returnPressed, this, &DiffTab::runDiff);
  connect(compareBtn, &QPushButton::clicked, this, &DiffTab::runDiff);
  connect(onlyDiffCheck, &QCheckBox::toggled, this, &DiffTab::populateTable);
  connect(exportBtn, &QPushButton::clicked, this, &DiffTab::exportDiff);

  retranslateUi();
}

void DiffTab::compareFiles(const QString &leftPath, const QString &rightPath) {
  leftEdit->setText(leftPath);
  rightEdit->setText(rightPath);
  runDiff();
}

void DiffTab::runDiff() {
  const QString leftPath = leftEdit->text().trimmed();
  const QString rightPath = rightEdit->text().trimmed();
  if (leftPath.isEmpty() || rightPath.isEmpty()) {
    const QString msg =
        lnk::trText("Select both Left and Right shortcut files to compare.");
    summaryLabel->setText(msg);
    emit statusMessage(msg);
    return;
  }

  QString error;
  auto leftReport = loadReportFromFile(leftPath, error);
  if (!leftReport) {
    hasDiff = false;
    exportBtn->setEnabled(false);
    table->setRowCount(0);
    summaryLabel->setText(error);
    emit statusMessage(error);
    return;
  }

  auto rightReport = loadReportFromFile(rightPath, error);
  if (!rightReport) {
    hasDiff = false;
    exportBtn->setEnabled(false);
    table->setRowCount(0);
    summaryLabel->setText(error);
    emit statusMessage(error);
    return;
  }

  const QString leftName = QFileInfo(leftPath).fileName();
  const QString rightName = QFileInfo(rightPath).fileName();
  currentDiff =
      lnk::diffReports(*leftReport, *rightReport, leftName, rightName);
  if (currentDiff.leftSize == 0)
    currentDiff.leftSize = leftReport->fileSize;
  if (currentDiff.rightSize == 0)
    currentDiff.rightSize = rightReport->fileSize;
  if (currentDiff.leftSha256.isEmpty())
    currentDiff.leftSha256 = leftReport->fileSha256;
  if (currentDiff.rightSha256.isEmpty())
    currentDiff.rightSha256 = rightReport->fileSha256;

  hasDiff = true;
  exportBtn->setEnabled(true);
  const QString summary = formatDiffSummary(currentDiff);
  summaryLabel->setText(summary);
  populateTable();
  emit statusMessage(summary);
}

void DiffTab::populateTable() {
  table->setRowCount(0);
  if (!hasDiff)
    return;

  const bool diffsOnly = onlyDiffCheck->isChecked();
  QList<const lnk::DiffRow *> visible;
  visible.reserve(currentDiff.rows.size());
  for (const auto &row : currentDiff.rows) {
    if (diffsOnly && row.kind == lnk::DiffKind::Unchanged)
      continue;
    visible.append(&row);
  }

  table->setRowCount(static_cast<int>(visible.size()));
  for (int r = 0; r < visible.size(); ++r) {
    const auto &entry = *visible.at(r);

    auto *secItem = new QTableWidgetItem(entry.section);
    auto *fieldItem = new QTableWidgetItem(entry.field);
    auto *leftItem = new QTableWidgetItem(entry.leftValue);
    leftItem->setToolTip(entry.leftValue);
    auto *rightItem = new QTableWidgetItem(entry.rightValue);
    rightItem->setToolTip(entry.rightValue);
    auto *statusItem = new QTableWidgetItem(diffStatusText(entry.kind));
    statusItem->setTextAlignment(Qt::AlignCenter);

    QColor bg;
    QColor fg;
    bool tinted = false;
    switch (entry.kind) {
    case lnk::DiffKind::Added:
      bg = QColor(232, 245, 233);
      fg = QColor(27, 94, 32);
      tinted = true;
      break;
    case lnk::DiffKind::Removed:
      bg = QColor(255, 235, 238);
      fg = QColor(183, 28, 28);
      tinted = true;
      break;
    case lnk::DiffKind::Changed:
      bg = QColor(255, 248, 225);
      fg = QColor(191, 90, 0);
      tinted = true;
      break;
    case lnk::DiffKind::Unchanged:
      break;
    }

    QTableWidgetItem *rowItems[kColumnCount] = {secItem, fieldItem, leftItem,
                                                rightItem, statusItem};
    for (int c = 0; c < kColumnCount; ++c) {
      if (tinted) {
        rowItems[c]->setBackground(bg);
        rowItems[c]->setForeground(fg);
      }
      table->setItem(r, c, rowItems[c]);
    }
  }
}

void DiffTab::exportDiff() {
  if (!hasDiff)
    return;

  QString selectedFilter;
  const QString outPath = QFileDialog::getSaveFileName(
      this, lnk::trText("Export diff"), "diff-report.md",
      "Markdown (*.md);;JSON (*.json)", &selectedFilter);
  if (outPath.isEmpty())
    return;

  const bool asJson =
      outPath.endsWith(".json", Qt::CaseInsensitive) ||
      (selectedFilter.contains("JSON", Qt::CaseInsensitive) &&
       !outPath.endsWith(".md", Qt::CaseInsensitive));

  const QByteArray payload = asJson ? lnk::diffToJson(currentDiff)
                                    : lnk::diffToMarkdown(currentDiff).toUtf8();

  QSaveFile output(outPath);
  if (!output.open(QIODevice::WriteOnly) ||
      output.write(payload) != payload.size() || !output.commit()) {
    QMessageBox::critical(this, lnk::trText("Export failed"),
                          output.errorString());
    return;
  }

  emit statusMessage(
      QString("%1: %2").arg(lnk::trText("Exported"), outPath));
}

void DiffTab::retranslateUi() {
  if (auto *leftLabel = findChild<QLabel *>("leftFileLabel"))
    leftLabel->setText(lnk::trText("Left file"));
  if (auto *rightLabel = findChild<QLabel *>("rightFileLabel"))
    rightLabel->setText(lnk::trText("Right file"));

  leftEdit->setPlaceholderText(
      lnk::trText("Choose first .lnk or .url file…"));
  rightEdit->setPlaceholderText(
      lnk::trText("Choose second .lnk or .url file…"));
  leftBrowse->setText(lnk::trText("Browse…"));
  rightBrowse->setText(lnk::trText("Browse…"));
  compareBtn->setText(lnk::trText("Compare"));
  onlyDiffCheck->setText(lnk::trText("Show differences only"));
  exportBtn->setText(lnk::trText("Export Diff…"));

  table->setHorizontalHeaderLabels({
      lnk::trText("Section"),
      lnk::trText("Field"),
      lnk::trText("Left"),
      lnk::trText("Right"),
      lnk::trText("Status"),
  });

  if (hasDiff) {
    summaryLabel->setText(formatDiffSummary(currentDiff));
    populateTable();
  } else {
    summaryLabel->setText(
        lnk::trText("Choose two shortcut files and click Compare."));
  }
}
