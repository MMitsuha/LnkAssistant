#include "batchtab.h"
#include "export.h"
#include "i18n.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QTableWidget>
#include <QVBoxLayout>
#include <exception>

namespace {

constexpr int kColFile = 0;
constexpr int kColKind = 1;
constexpr int kColTarget = 2;
constexpr int kColArguments = 3;
constexpr int kColRisk = 4;
constexpr int kColMachineId = 5;
constexpr int kColModified = 6;
constexpr int kColStatus = 7;
constexpr int kColumnCount = 8;

class SeverityTableItem : public QTableWidgetItem {
public:
  using QTableWidgetItem::QTableWidgetItem;

  bool operator<(const QTableWidgetItem &other) const override {
    return data(Qt::UserRole + 1).toInt() <
           other.data(Qt::UserRole + 1).toInt();
  }
};

void styleRiskItem(QTableWidgetItem *cell, lnk::RiskLevel level) {
  switch (level) {
  case lnk::RiskLevel::Clean:
    cell->setBackground(QColor(232, 245, 233));
    cell->setForeground(QColor(27, 94, 32));
    break;
  case lnk::RiskLevel::Low:
    cell->setBackground(QColor(227, 242, 253));
    cell->setForeground(QColor(21, 101, 192));
    break;
  case lnk::RiskLevel::Medium:
    cell->setBackground(QColor(255, 243, 224));
    cell->setForeground(QColor(230, 81, 0));
    break;
  case lnk::RiskLevel::High:
    cell->setBackground(QColor(255, 235, 238));
    cell->setForeground(QColor(198, 40, 40));
    break;
  case lnk::RiskLevel::Critical: {
    cell->setBackground(QColor(183, 28, 28));
    cell->setForeground(QColor(255, 255, 255));
    auto font = cell->font();
    font.setBold(true);
    cell->setFont(font);
    break;
  }
  }
}

QString formatBatchSummary(const QList<lnk::BatchItem> &items, int visibleCount,
                           bool filtered) {
  if (items.isEmpty())
    return lnk::trText("No shortcuts scanned yet.");

  int errorCount = 0;
  int highRiskCount = 0;
  for (const auto &item : items) {
    if (!item.error.isEmpty()) {
      ++errorCount;
    } else if (item.audit.level == lnk::RiskLevel::High ||
               item.audit.level == lnk::RiskLevel::Critical) {
      ++highRiskCount;
    }
  }

  QString summary = QString("%1: %2  ·  %3: %4  ·  %5: %6")
                        .arg(lnk::trText("Total"))
                        .arg(items.size())
                        .arg(lnk::trText("Errors"))
                        .arg(errorCount)
                        .arg(lnk::trText("High/Critical risk"))
                        .arg(highRiskCount);
  if (filtered) {
    summary += QString("  ·  %1: %2")
                   .arg(lnk::trText("Shown"))
                   .arg(visibleCount);
  }
  return summary;
}

QString describeMigrationExample(const lnk::MigrationChange &change) {
  const QString name = change.relativePath.isEmpty()
                           ? QFileInfo(change.filePath).fileName()
                           : change.relativePath;
  QStringList parts;
  if (change.targetChanged) {
    parts.append(QString("%1 -> %2")
                     .arg(change.original.target, change.updated.target));
  }
  if (change.workingDirChanged) {
    parts.append(
        QString("WorkDir: %1 -> %2")
            .arg(change.original.workingDir, change.updated.workingDir));
  }
  if (change.iconChanged) {
    parts.append(QString("Icon: %1 -> %2")
                     .arg(change.original.icon, change.updated.icon));
  }
  return QString("• %1: %2").arg(name, parts.join("; "));
}

} // namespace

BatchTab::BatchTab(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);

  // Toolbar row
  auto *toolbar = new QHBoxLayout;
  scanFolderBtn = new QPushButton(this);
  addFilesBtn = new QPushButton(this);
  clearBtn = new QPushButton(this);
  clearBtn->setEnabled(false);

  recursiveCheck = new QCheckBox(this);
  recursiveCheck->setChecked(true);

  filterEdit = new QLineEdit(this);
  filterEdit->setClearButtonEnabled(true);

  toolbar->addWidget(scanFolderBtn);
  toolbar->addWidget(addFilesBtn);
  toolbar->addWidget(clearBtn);
  toolbar->addWidget(recursiveCheck);
  toolbar->addWidget(filterEdit, 1);
  layout->addLayout(toolbar);

  // Export row
  auto *exportRow = new QHBoxLayout;
  exportJsonBtn = new QPushButton(this);
  exportCsvBtn = new QPushButton(this);
  exportMdBtn = new QPushButton(this);
  exportJsonBtn->setEnabled(false);
  exportCsvBtn->setEnabled(false);
  exportMdBtn->setEnabled(false);

  exportRow->addWidget(exportJsonBtn);
  exportRow->addWidget(exportCsvBtn);
  exportRow->addWidget(exportMdBtn);
  exportRow->addStretch();
  layout->addLayout(exportRow);

  // Table (QTableWidget — never QTreeWidget so MainWindow keeps InspectTab's
  // QTreeWidget as the sole QTreeWidget)
  table = new QTableWidget(0, kColumnCount, this);
  table->setAlternatingRowColors(true);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table->setSortingEnabled(true);
  table->verticalHeader()->setVisible(false);
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
  table->horizontalHeader()->setStretchLastSection(true);
  table->setColumnWidth(kColFile, 180);
  table->setColumnWidth(kColKind, 60);
  table->setColumnWidth(kColTarget, 240);
  table->setColumnWidth(kColArguments, 150);
  table->setColumnWidth(kColRisk, 90);
  table->setColumnWidth(kColMachineId, 110);
  table->setColumnWidth(kColModified, 150);
  layout->addWidget(table, 1);

  // Summary bar
  summaryLabel = new QLabel(this);
  summaryLabel->setWordWrap(true);
  layout->addWidget(summaryLabel);

  // Batch path migration group box
  migrateBox = new QGroupBox(this);
  auto *migrateLayout = new QVBoxLayout(migrateBox);

  auto *inputsRow = new QHBoxLayout;
  auto *findLabel = new QLabel(migrateBox);
  findLabel->setObjectName("findPrefixLabel");
  findEdit = new QLineEdit(migrateBox);
  findEdit->setClearButtonEnabled(true);

  auto *replaceLabel = new QLabel(migrateBox);
  replaceLabel->setObjectName("replaceWithLabel");
  replaceEdit = new QLineEdit(migrateBox);
  replaceEdit->setClearButtonEnabled(true);

  inputsRow->addWidget(findLabel);
  inputsRow->addWidget(findEdit, 1);
  inputsRow->addWidget(replaceLabel);
  inputsRow->addWidget(replaceEdit, 1);
  migrateLayout->addLayout(inputsRow);

  auto *migrateActions = new QHBoxLayout;
  previewMigrateBtn = new QPushButton(migrateBox);
  previewMigrateBtn->setEnabled(false);
  applyMigrateBtn = new QPushButton(migrateBox);
  applyMigrateBtn->setEnabled(false);
  migrateActions->addWidget(previewMigrateBtn);
  migrateActions->addWidget(applyMigrateBtn);
  migrateActions->addStretch();
  migrateLayout->addLayout(migrateActions);

  migrateSummary = new QLabel(migrateBox);
  migrateSummary->setWordWrap(true);
  migrateSummary->setTextInteractionFlags(Qt::TextSelectableByMouse);
  migrateLayout->addWidget(migrateSummary);

  layout->addWidget(migrateBox);

  // Connections
  connect(scanFolderBtn, &QPushButton::clicked, this, [this] {
    const QString dir = QFileDialog::getExistingDirectory(
        this, lnk::trText("Scan folder"));
    if (!dir.isEmpty())
      scanPaths({dir});
  });

  connect(addFilesBtn, &QPushButton::clicked, this, [this] {
    const QStringList files = QFileDialog::getOpenFileNames(
        this, lnk::trText("Add shortcut files"), {},
        lnk::trText("Shortcuts (*.lnk *.LNK *.url *.URL);;All files (*)"),
        nullptr, QFileDialog::DontResolveSymlinks);
    if (!files.isEmpty())
      scanPaths(files);
  });

  connect(clearBtn, &QPushButton::clicked, this, [this] {
    items.clear();
    pendingChanges.clear();
    table->setRowCount(0);
    clearBtn->setEnabled(false);
    exportJsonBtn->setEnabled(false);
    exportCsvBtn->setEnabled(false);
    exportMdBtn->setEnabled(false);
    previewMigrateBtn->setEnabled(false);
    applyMigrateBtn->setEnabled(false);
    migrateSummary->clear();
    summaryLabel->setText(formatBatchSummary(items, 0, false));
    emit statusMessage(lnk::trText("Cleared batch results."));
  });

  connect(filterEdit, &QLineEdit::textChanged, this, &BatchTab::applyFilter);

  connect(exportJsonBtn, &QPushButton::clicked, this,
          [this] { exportAs("json"); });
  connect(exportCsvBtn, &QPushButton::clicked, this,
          [this] { exportAs("csv"); });
  connect(exportMdBtn, &QPushButton::clicked, this, [this] { exportAs("md"); });

  connect(table, &QTableWidget::cellDoubleClicked, this,
          [this](int row, int /*column*/) {
            auto *fileCell = table->item(row, kColFile);
            if (!fileCell)
              return;
            bool ok = false;
            const int idx = fileCell->data(Qt::UserRole).toInt(&ok);
            if (ok && idx >= 0 && idx < items.size())
              emit openFileRequested(items.at(idx).filePath);
          });

  auto invalidateMigrationPreview = [this] {
    pendingChanges.clear();
    applyMigrateBtn->setEnabled(false);
  };
  connect(findEdit, &QLineEdit::textChanged, this, invalidateMigrationPreview);
  connect(replaceEdit, &QLineEdit::textChanged, this,
          invalidateMigrationPreview);

  connect(previewMigrateBtn, &QPushButton::clicked, this,
          &BatchTab::previewMigrationChanges);
  connect(applyMigrateBtn, &QPushButton::clicked, this,
          &BatchTab::applyMigrationChanges);

  retranslateUi();
}

void BatchTab::scanPaths(const QStringList &paths) {
  if (paths.isEmpty())
    return;

  QList<lnk::BatchItem> scanned;
  QApplication::setOverrideCursor(Qt::WaitCursor);
  try {
    scanned = lnk::scanPaths(paths, recursiveCheck->isChecked());
  } catch (const std::exception &e) {
    QApplication::restoreOverrideCursor();
    emit statusMessage(QString::fromUtf8(e.what()));
    return;
  }
  QApplication::restoreOverrideCursor();

  QHash<QString, int> existingByPath;
  existingByPath.reserve(items.size());
  for (int i = 0; i < items.size(); ++i)
    existingByPath.insert(items.at(i).filePath, i);

  for (const auto &entry : scanned) {
    auto it = existingByPath.constFind(entry.filePath);
    if (it != existingByPath.constEnd()) {
      items[it.value()] = entry;
    } else {
      existingByPath.insert(entry.filePath, static_cast<int>(items.size()));
      items.append(entry);
    }
  }

  pendingChanges.clear();
  applyMigrateBtn->setEnabled(false);
  migrateSummary->clear();

  const bool hasItems = !items.isEmpty();
  clearBtn->setEnabled(hasItems);
  exportJsonBtn->setEnabled(hasItems);
  exportCsvBtn->setEnabled(hasItems);
  exportMdBtn->setEnabled(hasItems);
  previewMigrateBtn->setEnabled(hasItems);

  populateTable();
  if (!filterEdit->text().trimmed().isEmpty())
    applyFilter(filterEdit->text());

  emit statusMessage(QString("%1: %2 (%3: %4)")
                         .arg(lnk::trText("Scanned"))
                         .arg(scanned.size())
                         .arg(lnk::trText("Total"))
                         .arg(items.size()));
}

void BatchTab::populateTable() {
  const bool wasSorting = table->isSortingEnabled();
  table->setSortingEnabled(false);
  table->setRowCount(0);
  table->setRowCount(static_cast<int>(items.size()));

  for (int i = 0; i < items.size(); ++i) {
    const auto &item = items.at(i);
    const QString displayName = item.relativePath.isEmpty()
                                    ? QFileInfo(item.filePath).fileName()
                                    : item.relativePath;

    auto *fileCell = new QTableWidgetItem(displayName);
    fileCell->setData(Qt::UserRole, i);
    fileCell->setToolTip(item.filePath);

    auto *kindCell = new QTableWidgetItem(item.kind.toUpper());
    kindCell->setTextAlignment(Qt::AlignCenter);

    auto *targetCell = new QTableWidgetItem(item.report.link.target);
    targetCell->setToolTip(item.report.link.target);

    auto *argsCell = new QTableWidgetItem(item.report.link.arguments);
    argsCell->setToolTip(item.report.link.arguments);

    auto *riskCell = new SeverityTableItem;
    riskCell->setTextAlignment(Qt::AlignCenter);
    if (item.error.isEmpty()) {
      const QString riskName = lnk::riskLevelName(item.audit.level);
      riskCell->setText(lnk::trText(riskName.toUtf8().constData()));
      riskCell->setData(Qt::UserRole + 1, static_cast<int>(item.audit.level));
      styleRiskItem(riskCell, item.audit.level);
      if (!item.audit.findings.isEmpty()) {
        QStringList tips;
        for (const auto &f : item.audit.findings) {
          const QString sevName = lnk::riskLevelName(f.severity);
          tips.append(QString("[%1] %2").arg(
              lnk::trText(sevName.toUtf8().constData()), f.title));
        }
        riskCell->setToolTip(tips.join('\n'));
      }
    } else {
      riskCell->setText("-");
      riskCell->setData(Qt::UserRole + 1, -1);
    }

    auto *machineCell = new QTableWidgetItem(item.report.tracker.machineId);
    auto *modifiedCell = new QTableWidgetItem(item.report.modifiedUtc);

    auto *statusCell = new QTableWidgetItem;
    if (!item.error.isEmpty()) {
      statusCell->setText(item.error);
      statusCell->setToolTip(item.error);
      statusCell->setBackground(QColor(255, 235, 238));
      statusCell->setForeground(QColor(183, 28, 28));
    } else if (!item.audit.findings.isEmpty()) {
      statusCell->setText(QString("%1: %2")
                              .arg(lnk::trText("Findings"))
                              .arg(item.audit.findings.size()));
    } else {
      statusCell->setText(QStringLiteral("OK"));
    }

    table->setItem(i, kColFile, fileCell);
    table->setItem(i, kColKind, kindCell);
    table->setItem(i, kColTarget, targetCell);
    table->setItem(i, kColArguments, argsCell);
    table->setItem(i, kColRisk, riskCell);
    table->setItem(i, kColMachineId, machineCell);
    table->setItem(i, kColModified, modifiedCell);
    table->setItem(i, kColStatus, statusCell);
  }

  table->setSortingEnabled(wasSorting);
  summaryLabel->setText(
      formatBatchSummary(items, static_cast<int>(items.size()), false));
}

void BatchTab::applyFilter(const QString &text) {
  const QString needle = text.trimmed();
  int visibleCount = 0;

  for (int row = 0; row < table->rowCount(); ++row) {
    bool match = needle.isEmpty();
    if (!match) {
      for (int col = 0; col < kColumnCount; ++col) {
        if (auto *cell = table->item(row, col);
            cell && cell->text().contains(needle, Qt::CaseInsensitive)) {
          match = true;
          break;
        }
      }
    }
    if (!match) {
      if (auto *fileCell = table->item(row, kColFile)) {
        bool ok = false;
        const int idx = fileCell->data(Qt::UserRole).toInt(&ok);
        if (ok && idx >= 0 && idx < items.size() &&
            items.at(idx).filePath.contains(needle, Qt::CaseInsensitive)) {
          match = true;
        }
      }
    }
    table->setRowHidden(row, !match);
    if (match)
      ++visibleCount;
  }

  summaryLabel->setText(
      formatBatchSummary(items, visibleCount, !needle.isEmpty()));
}

void BatchTab::exportAs(const QString &format) {
  if (items.isEmpty())
    return;

  QString defaultName;
  QString filter;
  QByteArray payload;

  if (format == "json") {
    defaultName = "batch-report.json";
    filter = "JSON (*.json)";
    payload = lnk::batchToJson(items);
  } else if (format == "csv") {
    defaultName = "batch-report.csv";
    filter = "CSV (*.csv)";
    payload = lnk::batchToCsv(items).toUtf8();
  } else if (format == "md") {
    defaultName = "batch-report.md";
    filter = "Markdown (*.md)";
    payload = lnk::batchToMarkdown(items).toUtf8();
  } else {
    return;
  }

  const QString outPath = QFileDialog::getSaveFileName(
      this, lnk::trText("Export batch report"), defaultName, filter);
  if (outPath.isEmpty())
    return;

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

void BatchTab::previewMigrationChanges() {
  pendingChanges.clear();
  applyMigrateBtn->setEnabled(false);

  const QString findText = findEdit->text();
  const QString replaceText = replaceEdit->text();
  if (items.isEmpty() || findText.isEmpty()) {
    migrateSummary->setText(
        lnk::trText("Scan shortcuts and enter a find prefix to preview."));
    return;
  }

  const auto rawChanges = lnk::previewMigration(items, findText, replaceText);
  for (const auto &change : rawChanges) {
    if (change.anyChange())
      pendingChanges.append(change);
  }

  QStringList lines;
  lines.append(lnk::trText("%1 of %2 shortcuts will be updated")
                   .arg(pendingChanges.size())
                   .arg(items.size()));

  constexpr int kMaxExamples = 5;
  const int shown = qMin(static_cast<int>(pendingChanges.size()), kMaxExamples);
  for (int i = 0; i < shown; ++i)
    lines.append(describeMigrationExample(pendingChanges.at(i)));

  if (pendingChanges.size() > kMaxExamples) {
    lines.append(QString("… (+%1 %2)")
                     .arg(pendingChanges.size() - kMaxExamples)
                     .arg(lnk::trText("more")));
  }

  migrateSummary->setText(lines.join('\n'));
  applyMigrateBtn->setEnabled(!pendingChanges.isEmpty());
  emit statusMessage(lines.first());
}

void BatchTab::applyMigrationChanges() {
  if (pendingChanges.isEmpty())
    return;

  const QString outDir = QFileDialog::getExistingDirectory(
      this, lnk::trText("Choose output directory for migrated shortcuts"));
  if (outDir.isEmpty())
    return;

  const auto result = lnk::applyMigration(pendingChanges, outDir);

  QString summary = QString("%1: %2 / %3  →  %4")
                        .arg(lnk::trText("Migrated shortcuts written"))
                        .arg(result.written)
                        .arg(result.matched)
                        .arg(outDir);
  if (!result.errors.isEmpty()) {
    summary += QString("  (%1: %2)")
                   .arg(lnk::trText("Errors"))
                   .arg(result.errors.size());
  }

  migrateSummary->setText(summary);
  emit statusMessage(summary);

  if (!result.errors.isEmpty()) {
    QMessageBox::warning(this, lnk::trText("Migration completed with errors"),
                         summary + "\n\n" + result.errors.join('\n'));
  } else {
    QMessageBox::information(this, lnk::trText("Migration complete"), summary);
  }
}

void BatchTab::retranslateUi() {
  scanFolderBtn->setText(lnk::trText("Scan folder…"));
  addFilesBtn->setText(lnk::trText("Add files…"));
  clearBtn->setText(lnk::trText("Clear"));
  recursiveCheck->setText(lnk::trText("Recursive"));
  filterEdit->setPlaceholderText(lnk::trText("Filter…"));

  exportJsonBtn->setText(lnk::trText("Export JSON…"));
  exportCsvBtn->setText(lnk::trText("Export CSV…"));
  exportMdBtn->setText(lnk::trText("Export Markdown…"));

  table->setHorizontalHeaderLabels({
      lnk::trText("File"),
      lnk::trText("Kind"),
      lnk::trText("Target"),
      lnk::trText("Arguments"),
      lnk::trText("Risk"),
      lnk::trText("Machine ID"),
      lnk::trText("Modified"),
      QString("%1/%2").arg(lnk::trText("Status"), lnk::trText("Error")),
  });

  migrateBox->setTitle(lnk::trText("Batch path migration"));
  if (auto *findLabel = migrateBox->findChild<QLabel *>("findPrefixLabel"))
    findLabel->setText(lnk::trText("Find prefix"));
  if (auto *replaceLabel = migrateBox->findChild<QLabel *>("replaceWithLabel"))
    replaceLabel->setText(lnk::trText("Replace with"));

  findEdit->setPlaceholderText(
      QStringLiteral(R"(D:\Tools or \\old-nas\share)"));
  replaceEdit->setPlaceholderText(
      QStringLiteral(R"(E:\Tools or \\new-nas\share)"));
  previewMigrateBtn->setText(lnk::trText("Preview changes"));
  applyMigrateBtn->setText(lnk::trText("Apply migration…"));

  if (!items.isEmpty()) {
    populateTable();
    if (!filterEdit->text().trimmed().isEmpty())
      applyFilter(filterEdit->text());
  } else {
    summaryLabel->setText(formatBatchSummary(items, 0, false));
  }
}
