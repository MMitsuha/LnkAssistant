#include "pathmapdialog.h"
#include "i18n.h"
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <functional>

PathMapDialog::PathMapDialog(QWidget *parent) : QDialog(parent) {
  setWindowTitle(lnk::trText("Cross-platform path mappings"));
  resize(660, 380);

  auto *layout = new QVBoxLayout(this);
  layout->setSpacing(10);

  auto *hint = new QLabel(
      lnk::trText(
          "Map Windows drive or UNC path prefixes to local directories for "
          "cross-platform inspection (never executed).\n"
          "Examples: C:\\ -> ~/.wine/drive_c   |   "
          "\\\\server\\share -> /Volumes/share"),
      this);
  hint->setWordWrap(true);
  layout->addWidget(hint);

  table = new QTableWidget(0, 2, this);
  table->setHorizontalHeaderLabels(
      {lnk::trText("Windows prefix"), lnk::trText("Local prefix")});
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  table->verticalHeader()->setVisible(false);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::ExtendedSelection);
  table->setAlternatingRowColors(true);
  layout->addWidget(table, 1);

  for (const auto &rule : lnk::loadPathRules())
    addRow(rule.windowsPrefix, rule.localPrefix);

  auto *actions = new QHBoxLayout;
  auto *addBtn = new QPushButton(lnk::trText("Add rule"), this);
  auto *removeBtn = new QPushButton(lnk::trText("Remove selected"), this);
  auto *browseBtn = new QPushButton(lnk::trText("Browse local…"), this);

  actions->addWidget(addBtn);
  actions->addWidget(removeBtn);
  actions->addWidget(browseBtn);
  actions->addStretch();
  layout->addLayout(actions);

  auto *buttons = new QDialogButtonBox(
      QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
  if (auto *okBtn = buttons->button(QDialogButtonBox::Ok))
    okBtn->setText(lnk::trText("OK"));
  if (auto *cancelBtn = buttons->button(QDialogButtonBox::Cancel))
    cancelBtn->setText(lnk::trText("Cancel"));
  layout->addWidget(buttons);

  connect(addBtn, &QPushButton::clicked, this, [this] {
    const int row = table->rowCount();
    addRow();
    table->setCurrentCell(row, 0);
    if (auto *item = table->item(row, 0))
      table->editItem(item);
  });

  connect(removeBtn, &QPushButton::clicked, this, [this] {
    QList<int> rows;
    for (const auto &range : table->selectedRanges()) {
      for (int r = range.topRow(); r <= range.bottomRow(); ++r) {
        if (!rows.contains(r))
          rows.append(r);
      }
    }
    if (rows.isEmpty() && table->currentRow() >= 0)
      rows.append(table->currentRow());
    std::sort(rows.begin(), rows.end(), std::greater<int>());
    for (int r : rows)
      table->removeRow(r);
  });

  connect(browseBtn, &QPushButton::clicked, this, [this] {
    int row = table->currentRow();
    if (row < 0) {
      row = table->rowCount();
      addRow();
      table->setCurrentCell(row, 1);
    }
    QString initial;
    if (auto *item = table->item(row, 1))
      initial = item->text().trimmed();
    const QString dir = QFileDialog::getExistingDirectory(
        this, lnk::trText("Choose local directory"), initial);
    if (!dir.isEmpty()) {
      auto *item = table->item(row, 1);
      if (!item) {
        item = new QTableWidgetItem;
        table->setItem(row, 1, item);
      }
      item->setText(dir);
    }
  });

  connect(buttons, &QDialogButtonBox::accepted, this, [this] {
    lnk::savePathRules(rules());
    accept();
  });
  connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void PathMapDialog::addRow(const QString &winPrefix,
                           const QString &localPrefix) {
  const int row = table->rowCount();
  table->insertRow(row);
  table->setItem(row, 0, new QTableWidgetItem(winPrefix));
  table->setItem(row, 1, new QTableWidgetItem(localPrefix));
}

QList<lnk::PathRule> PathMapDialog::rules() const {
  QList<lnk::PathRule> out;
  for (int row = 0; row < table->rowCount(); ++row) {
    const auto *winItem = table->item(row, 0);
    const auto *locItem = table->item(row, 1);
    const QString win = winItem ? winItem->text().trimmed() : QString();
    const QString loc = locItem ? locItem->text().trimmed() : QString();
    if (!win.isEmpty() && !loc.isEmpty())
      out.append({win, loc});
  }
  return out;
}
