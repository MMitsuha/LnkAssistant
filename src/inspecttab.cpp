#include "inspecttab.h"
#include "export.h"
#include "hexview.h"
#include "i18n.h"
#include "icondialog.h"
#include "pathmap.h"
#include "urlshortcut.h"
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QShortcut>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTabBar>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <exception>
#include <limits>
#include <utility>

namespace {
constexpr int kSpanOffsetRole = Qt::UserRole;
constexpr int kSpanLengthRole = Qt::UserRole + 1;

void setItemSpan(QTreeWidgetItem *item, lnk::ByteSpan span) {
  if (!item || !span.valid())
    return;
  item->setData(0, kSpanOffsetRole, QVariant::fromValue<qlonglong>(span.offset));
  item->setData(0, kSpanLengthRole, QVariant::fromValue<qlonglong>(span.length));
}

lnk::ByteSpan itemSpan(const QTreeWidgetItem *item) {
  if (!item)
    return {};
  const QVariant off = item->data(0, kSpanOffsetRole);
  const QVariant len = item->data(0, kSpanLengthRole);
  if (!off.isValid() || !len.isValid())
    return {};
  return {static_cast<qsizetype>(off.toLongLong()),
          static_cast<qsizetype>(len.toLongLong())};
}

QColor sectionRegionColor(const QString &title, int index) {
  const QString lower = title.toLower();
  if (lower.contains(QStringLiteral("header")))
    return QColor(59, 130, 246, 48); // Blue
  if (lower.contains(QStringLiteral("id list")) ||
      lower.contains(QStringLiteral("idlist")))
    return QColor(16, 185, 129, 48); // Emerald
  if (lower.contains(QStringLiteral("link info")))
    return QColor(245, 158, 11, 48); // Amber
  if (lower.contains(QStringLiteral("string")))
    return QColor(168, 85, 247, 48); // Purple
  if (lower.contains(QStringLiteral("extra")))
    return QColor(236, 72, 153, 48); // Pink
  if (lower.contains(QStringLiteral("overlay")) ||
      lower.contains(QStringLiteral("trailing")))
    return QColor(239, 68, 68, 64); // Crimson

  static const QColor kPalette[] = {
      QColor(59, 130, 246, 44), QColor(16, 185, 129, 44),
      QColor(245, 158, 11, 44), QColor(168, 85, 247, 44),
      QColor(236, 72, 153, 44), QColor(99, 102, 241, 44),
  };
  return kPalette[index % 6];
}

QString riskColorHex(lnk::RiskLevel level) {
  switch (level) {
  case lnk::RiskLevel::Clean:
    return QStringLiteral("#15803d");
  case lnk::RiskLevel::Low:
    return QStringLiteral("#2563eb");
  case lnk::RiskLevel::Medium:
    return QStringLiteral("#d97706");
  case lnk::RiskLevel::High:
    return QStringLiteral("#ea580c");
  case lnk::RiskLevel::Critical:
    return QStringLiteral("#dc2626");
  }
  return QStringLiteral("#15803d");
}

QString localizedRiskName(lnk::RiskLevel level) {
  switch (level) {
  case lnk::RiskLevel::Clean:
    return lnk::trText("Clean");
  case lnk::RiskLevel::Low:
    return lnk::trText("Low");
  case lnk::RiskLevel::Medium:
    return lnk::trText("Medium");
  case lnk::RiskLevel::High:
    return lnk::trText("High");
  case lnk::RiskLevel::Critical:
    return lnk::trText("Critical");
  }
  return lnk::riskLevelName(level);
}

bool looksLikeUrlBytes(QByteArrayView data) {
  if (data.startsWith(lnk::signature))
    return false;
  const QByteArray sample = QByteArray::fromRawData(
      data.data(), std::min<qsizetype>(data.size(), 4096));
  return sample.contains("[InternetShortcut]") ||
         (sample.contains("[DEFAULT]") && sample.contains("BASEURL="));
}
} // namespace

InspectTab::InspectTab(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);
  layout->setContentsMargins(10, 8, 10, 8);
  layout->setSpacing(6);

  // Multi-document tab bar (hidden until >= 2 documents are open)
  docTabs = new QTabBar(this);
  docTabs->setTabsClosable(true);
  docTabs->setMovable(false);
  docTabs->setExpanding(false);
  docTabs->setDocumentMode(true);
  docTabs->setElideMode(Qt::ElideMiddle);
  docTabs->setVisible(false);
  layout->addWidget(docTabs);

  connect(docTabs, &QTabBar::currentChanged, this, &InspectTab::switchDocument);
  connect(docTabs, &QTabBar::tabCloseRequested, this,
          &InspectTab::closeDocument);

  // Top path row
  auto *sourceRow = new QHBoxLayout;
  source = new QLineEdit(this);
  source->setAcceptDrops(false);
  source->setClearButtonEnabled(true);
  browseBtn = new QPushButton(this);
  sourceRow->addWidget(source, 1);
  sourceRow->addWidget(browseBtn);
  layout->addLayout(sourceRow);

  // Settings + Filter + Hex toggle row
  auto *settingsRow = new QHBoxLayout;
  encodingLabel = new QLabel(this);
  encoding = new QComboBox(this);
  encoding->addItem(QStringLiteral("Western (1252)"), 1252);
  encoding->addItem(QStringLiteral("GBK (936)"), 936);
  encoding->addItem(QStringLiteral("Big5 (950)"), 950);
  encoding->addItem(QStringLiteral("Japanese (932)"), 932);
  encoding->addItem(QStringLiteral("Korean (949)"), 949);
  encoding->addItem(QStringLiteral("Cyrillic (1251)"), 1251);
  encoding->addItem(QStringLiteral("UTF-8"), 65001);
  encoding->addItem(QStringLiteral("Latin-1"), 28591);

  limitLabel = new QLabel(this);
  sizeLimit = new QComboBox(this);
  for (int size : {16, 64, 256})
    sizeLimit->addItem(QStringLiteral("%1 MiB").arg(size), size);

  filterEdit = new QLineEdit(this);
  filterEdit->setClearButtonEnabled(true);
  filterEdit->setMinimumWidth(150);
  filterEdit->setMaximumWidth(260);

  hexToggleBtn = new QToolButton(this);
  hexToggleBtn->setCheckable(true);
  hexToggleBtn->setChecked(true);

  settingsRow->addWidget(encodingLabel);
  settingsRow->addWidget(encoding);
  settingsRow->addSpacing(8);
  settingsRow->addWidget(limitLabel);
  settingsRow->addWidget(sizeLimit);
  settingsRow->addStretch(1);
  settingsRow->addWidget(filterEdit);
  settingsRow->addWidget(hexToggleBtn);
  layout->addLayout(settingsRow);

  // Legacy Encoding Auto-Candidate Banner
  legacyBanner = new QFrame(this);
  legacyBanner->setObjectName(QStringLiteral("legacyBanner"));
  legacyBanner->setFrameShape(QFrame::StyledPanel);
  legacyBanner->setStyleSheet(QStringLiteral(
      "QFrame#legacyBanner { background: rgba(245, 158, 11, 0.14); "
      "border: 1px solid rgba(245, 158, 11, 0.45); border-radius: 6px; }"));
  legacyLayout = new QHBoxLayout(legacyBanner);
  legacyLayout->setContentsMargins(8, 5, 8, 5);
  legacyLayout->setSpacing(6);
  legacyLabel = new QLabel(legacyBanner);
  legacyLayout->addWidget(legacyLabel);
  legacyLayout->addStretch(1);
  legacyBanner->setVisible(false);
  layout->addWidget(legacyBanner);

  // Summary & Risk Card
  summaryCard = new QFrame(this);
  summaryCard->setObjectName(QStringLiteral("summaryCard"));
  summaryCard->setFrameShape(QFrame::StyledPanel);
  summaryCard->setStyleSheet(QStringLiteral(
      "QFrame#summaryCard { border: 1px solid palette(mid); "
      "border-radius: 6px; }"));
  auto *summaryLayout = new QVBoxLayout(summaryCard);
  summaryLayout->setContentsMargins(10, 8, 10, 8);
  summaryLayout->setSpacing(6);

  auto *topSummaryRow = new QHBoxLayout;
  topSummaryRow->setSpacing(6);
  riskBadge = new QLabel(summaryCard);
  editInGenBtn = new QToolButton(summaryCard);
  sanitizeBtn = new QToolButton(summaryCard);
  exportReportBtn = new QToolButton(summaryCard);
  exportOverlayBtn = new QToolButton(summaryCard);
  exportOverlayBtn->setVisible(false);

  topSummaryRow->addWidget(riskBadge);
  topSummaryRow->addStretch(1);
  topSummaryRow->addWidget(editInGenBtn);
  topSummaryRow->addWidget(sanitizeBtn);
  topSummaryRow->addWidget(exportReportBtn);
  topSummaryRow->addWidget(exportOverlayBtn);
  summaryLayout->addLayout(topSummaryRow);

  auto *cmdRow = new QHBoxLayout;
  cmdRow->setSpacing(6);
  cmdTitleLabel = new QLabel(summaryCard);
  cmdPreview = new QLineEdit(summaryCard);
  cmdPreview->setReadOnly(true);
  cmdPreview->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
  copyCmdBtn = new QToolButton(summaryCard);
  cmdRow->addWidget(cmdTitleLabel);
  cmdRow->addWidget(cmdPreview, 1);
  cmdRow->addWidget(copyCmdBtn);
  summaryLayout->addLayout(cmdRow);

  riskDetails = new QLabel(summaryCard);
  riskDetails->setWordWrap(true);
  riskDetails->setTextFormat(Qt::RichText);
  riskDetails->setTextInteractionFlags(Qt::TextSelectableByMouse);
  riskDetails->setVisible(false);
  summaryLayout->addWidget(riskDetails);

  summaryCard->setVisible(false);
  layout->addWidget(summaryCard);

  // Cross-platform Mapped Path Banner
  mappedBanner = new QFrame(this);
  mappedBanner->setObjectName(QStringLiteral("mappedBanner"));
  mappedBanner->setFrameShape(QFrame::StyledPanel);
  mappedBanner->setStyleSheet(QStringLiteral(
      "QFrame#mappedBanner { background: rgba(59, 130, 246, 0.12); "
      "border: 1px solid rgba(59, 130, 246, 0.35); border-radius: 6px; }"));
  auto *mappedLayout = new QHBoxLayout(mappedBanner);
  mappedLayout->setContentsMargins(8, 5, 8, 5);
  mappedLayout->setSpacing(6);
  mappedLabel = new QLabel(mappedBanner);
  mappedLabel->setWordWrap(true);
  mappedLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
  revealMappedBtn = new QToolButton(mappedBanner);
  previewMappedIconBtn = new QToolButton(mappedBanner);
  mappedLayout->addWidget(mappedLabel, 1);
  mappedLayout->addWidget(revealMappedBtn);
  mappedLayout->addWidget(previewMappedIconBtn);
  mappedBanner->setVisible(false);
  layout->addWidget(mappedBanner);

  // Jump List Panel
  jumpListPanel = new QFrame(this);
  jumpListPanel->setObjectName(QStringLiteral("jumpListPanel"));
  jumpListPanel->setFrameShape(QFrame::StyledPanel);
  auto *jlLayout = new QVBoxLayout(jumpListPanel);
  jlLayout->setContentsMargins(8, 6, 8, 6);
  jlLayout->setSpacing(4);
  jumpListLabel = new QLabel(jumpListPanel);
  auto jlFont = jumpListLabel->font();
  jlFont.setBold(true);
  jumpListLabel->setFont(jlFont);
  jumpListWidget = new QListWidget(jumpListPanel);
  jumpListWidget->setMaximumHeight(150);
  jumpListWidget->setAlternatingRowColors(true);
  jlLayout->addWidget(jumpListLabel);
  jlLayout->addWidget(jumpListWidget);
  jumpListPanel->setVisible(false);
  layout->addWidget(jumpListPanel);

  // Main Tree + HexView Splitter
  splitter = new QSplitter(Qt::Horizontal, this);
  tree = new QTreeWidget(splitter);
  tree->setAlternatingRowColors(true);
  tree->setColumnCount(2);
  tree->setColumnWidth(0, 225);
  tree->header()->setStretchLastSection(false);
  tree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
  tree->setUniformRowHeights(true);

  hexView = new HexView(splitter);
  splitter->addWidget(tree);
  splitter->addWidget(hexView);
  splitter->setStretchFactor(0, 3);
  splitter->setStretchFactor(1, 2);
  splitter->setSizes({520, 420});
  layout->addWidget(splitter, 1);

  // Bottom row
  auto *bottomRow = new QHBoxLayout;
  previewIconBtn = new QPushButton(this);
  copyValueBtn = new QPushButton(this);
  bottomRow->addWidget(previewIconBtn);
  bottomRow->addStretch(1);
  bottomRow->addWidget(copyValueBtn);
  layout->addLayout(bottomRow);

  // Connections
  auto reparseCurrent = [this] {
    if (currentDoc < 0 || currentDoc >= docs.size())
      return;
    const auto &doc = docs[currentDoc];
    if (!doc.path.isEmpty()) {
      inspectFile(doc.path, false);
    } else if (!doc.rawBytes.isEmpty()) {
      const QString title = doc.title;
      const QByteArray raw = doc.rawBytes;
      inspectBytes(title, raw, {});
    } else if (!source->text().trimmed().isEmpty()) {
      inspectFile(source->text().trimmed(), false);
    }
  };
  connect(encoding, &QComboBox::currentIndexChanged, this, reparseCurrent);
  connect(sizeLimit, &QComboBox::currentIndexChanged, this, reparseCurrent);

  connect(filterEdit, &QLineEdit::textChanged, this,
          &InspectTab::applyTreeFilter);
  connect(hexToggleBtn, &QToolButton::toggled, hexView, &QWidget::setVisible);

  connect(source, &QLineEdit::textEdited, this, [this](const QString &text) {
    updatingSelection = true;
    tree->clear();
    hexView->clear();
    updatingSelection = false;
    summaryCard->setVisible(false);
    legacyBanner->setVisible(false);
    mappedBanner->setVisible(false);
    jumpListPanel->setVisible(false);
    if (currentDoc >= 0 && currentDoc < docs.size() && text.isEmpty()) {
      docs[currentDoc] = DocumentState{lnk::trText("Untitled")};
      docTabs->setTabText(currentDoc, docs[currentDoc].title);
    }
    emit statusMessage({});
  });
  connect(source, &QLineEdit::returnPressed, this, [this] {
    const QString path = source->text().trimmed();
    if (!path.isEmpty())
      inspectFile(path, false);
  });

  connect(browseBtn, &QPushButton::clicked, this, [this] {
    const QStringList paths = QFileDialog::getOpenFileNames(
        this, lnk::trText("Open shortcut"), {},
        lnk::trText(
            "Shortcuts & Jump Lists (*.lnk *.LNK *.url *.URL "
            "*.automaticDestinations-ms *.customDestinations-ms);;"
            "Shell Links (*.lnk *.LNK);;"
            "Internet Shortcuts (*.url *.URL);;"
            "Jump Lists (*.automaticDestinations-ms *.customDestinations-ms);;"
            "All files (*)"),
        nullptr, QFileDialog::DontResolveSymlinks);
    for (int i = 0; i < paths.size(); ++i) {
      const bool newTab =
          (i > 0) || (paths.size() > 1 && currentDoc >= 0 &&
                      currentDoc < docs.size() && docs[currentDoc].loaded);
      inspectFile(paths[i], newTab);
    }
  });

  connect(tree, &QTreeWidget::currentItemChanged, this,
          [this](QTreeWidgetItem *, QTreeWidgetItem *) {
            onTreeItemSelected();
          });
  connect(tree, &QTreeWidget::itemClicked, this,
          [this](QTreeWidgetItem *, int) { onTreeItemSelected(); });
  connect(hexView, &HexView::byteClicked, this, &InspectTab::onHexByteClicked);

  connect(jumpListWidget, &QListWidget::currentRowChanged, this,
          [this](int row) {
            if (updatingSelection || currentDoc < 0 ||
                currentDoc >= docs.size())
              return;
            auto &doc = docs[currentDoc];
            if (!doc.isJumpList || row < 0 ||
                row >= doc.jumpList.entries.size())
              return;
            doc.selectedJumpEntry = row;
            const auto &entry = doc.jumpList.entries[row];
            if (!entry.error.isEmpty() && entry.report.sections.isEmpty()) {
              updatingSelection = true;
              tree->clear();
              hexView->setData(entry.lnkBytes);
              updatingSelection = false;
              summaryCard->setVisible(false);
              legacyBanner->setVisible(false);
              mappedBanner->setVisible(false);
              emit statusMessage(entry.error);
              return;
            }
            const auto entryAudit =
                lnk::audit(entry.report, entry.streamName, entry.lnkBytes);
            renderReport(entry.report, entryAudit, entry.lnkBytes, doc.path);
          });

  connect(copyCmdBtn, &QToolButton::clicked, this,
          &InspectTab::copyEffectiveCommand);
  connect(editInGenBtn, &QToolButton::clicked, this, [this] {
    if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
      return;
    const auto &doc = docs[currentDoc];
    if (doc.isJumpList) {
      if (doc.selectedJumpEntry >= 0 &&
          doc.selectedJumpEntry < doc.jumpList.entries.size()) {
        emit editInGenerateRequested(
            doc.jumpList.entries[doc.selectedJumpEntry].report.link);
      }
      return;
    }
    emit editInGenerateRequested(doc.report.link);
  });
  connect(sanitizeBtn, &QToolButton::clicked, this,
          &InspectTab::saveSanitizedCopy);
  connect(exportReportBtn, &QToolButton::clicked, this,
          &InspectTab::exportReport);
  connect(exportOverlayBtn, &QToolButton::clicked, this,
          &InspectTab::exportOverlay);

  connect(revealMappedBtn, &QToolButton::clicked, this, [this] {
    if (currentMappedTarget.isEmpty())
      return;
    if (!lnk::revealInFileManager(currentMappedTarget))
      emit statusMessage(
          lnk::trText("Could not reveal mapped path in file manager."));
  });
  connect(previewMappedIconBtn, &QToolButton::clicked, this, [this] {
    if (currentMappedIcon.isEmpty())
      return;
    qint32 iconIdx = 0;
    if (currentDoc >= 0 && currentDoc < docs.size() && docs[currentDoc].loaded) {
      const auto &doc = docs[currentDoc];
      if (doc.isJumpList && doc.selectedJumpEntry >= 0 &&
          doc.selectedJumpEntry < doc.jumpList.entries.size()) {
        iconIdx = doc.jumpList.entries[doc.selectedJumpEntry].report.link.iconIndex;
      } else {
        iconIdx = doc.report.link.iconIndex;
      }
    }
    IconBrowserDialog dialog(currentMappedIcon, iconIdx, false, this);
    dialog.exec();
  });

  connect(previewIconBtn, &QPushButton::clicked, this,
          &InspectTab::openIconBrowser);
  connect(copyValueBtn, &QPushButton::clicked, this, [this] {
    if (auto *item = tree->currentItem()) {
      const QString val =
          item->text(1).isEmpty() ? item->text(0) : item->text(1);
      QApplication::clipboard()->setText(val);
      emit statusMessage(lnk::trText("Value copied to clipboard."));
    }
  });
  auto *copyShortcut = new QShortcut(QKeySequence::Copy, tree);
  copyShortcut->setContext(Qt::WidgetShortcut);
  connect(copyShortcut, &QShortcut::activated, copyValueBtn,
          &QPushButton::click);

  addDocumentTab(lnk::trText("Untitled"));
  retranslateUi();
}

void InspectTab::addDocumentTab(const QString &title) {
  DocumentState state;
  state.title = title.isEmpty() ? lnk::trText("Untitled") : title;
  docs.append(std::move(state));

  const QSignalBlocker blocker(docTabs);
  const int idx = docTabs->addTab(docs.last().title);
  docTabs->setCurrentIndex(idx);
  currentDoc = idx;
  docTabs->setVisible(docs.size() > 1);
}

void InspectTab::switchDocument(int index) {
  if (index < 0 || index >= docs.size())
    return;
  currentDoc = index;
  renderCurrentDocument();
}

void InspectTab::closeDocument(int index) {
  if (index < 0 || index >= docs.size())
    return;
  if (docs.size() == 1) {
    docs[0] = DocumentState{};
    docs[0].title = lnk::trText("Untitled");
    docTabs->setTabText(0, docs[0].title);
    docTabs->setTabToolTip(0, {});
    docTabs->setVisible(false);
    currentDoc = 0;
    renderCurrentDocument();
    return;
  }

  docs.removeAt(index);
  {
    const QSignalBlocker blocker(docTabs);
    docTabs->removeTab(index);
    if (currentDoc == index)
      currentDoc = std::min(index, static_cast<int>(docs.size()) - 1);
    else if (currentDoc > index)
      --currentDoc;
    docTabs->setCurrentIndex(currentDoc);
  }
  docTabs->setVisible(docs.size() > 1);
  renderCurrentDocument();
}

void InspectTab::inspectFile(const QString &path, bool openInNewTab) {
  if (docs.isEmpty())
    addDocumentTab(lnk::trText("Untitled"));

  if (openInNewTab && currentDoc >= 0 && currentDoc < docs.size() &&
      (docs[currentDoc].loaded || !docs[currentDoc].path.isEmpty())) {
    addDocumentTab(QFileInfo(path).fileName());
  }

  auto &doc = docs[currentDoc];
  const QFileInfo fi(path);
  doc = DocumentState{};
  doc.path = path;
  doc.title = fi.fileName().isEmpty() ? path : fi.fileName();
  docTabs->setTabText(currentDoc, doc.title);
  docTabs->setTabToolTip(currentDoc, path);
  source->setText(path);

  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    doc.statusText = file.errorString();
    renderCurrentDocument();
    return;
  }

  const int maxMiB = sizeLimit->currentData().toInt();
  const qint64 limit = static_cast<qint64>(maxMiB) * 1024 * 1024;
  if (file.size() > limit) {
    doc.statusText = lnk::trText("File exceeds the selected read limit.");
    renderCurrentDocument();
    return;
  }

  const QByteArray data = file.read(limit + 1);
  if (file.error() != QFileDevice::NoError) {
    doc.statusText = file.errorString();
    renderCurrentDocument();
    return;
  }
  if (data.size() > limit) {
    doc.statusText = lnk::trText("File exceeds the selected read limit.");
    renderCurrentDocument();
    return;
  }

  inspectBytes(doc.title, data, path);
}

void InspectTab::inspectBytes(const QString &displayName,
                              const QByteArray &data, const QString &filePath) {
  if (docs.isEmpty())
    addDocumentTab(displayName);

  auto &doc = docs[currentDoc];
  doc = DocumentState{};
  doc.title = displayName.isEmpty() ? lnk::trText("Untitled") : displayName;
  doc.path = filePath;
  doc.rawBytes = data;
  docTabs->setTabText(currentDoc, doc.title);
  docTabs->setTabToolTip(currentDoc, filePath.isEmpty() ? doc.title : filePath);
  source->setText(filePath.isEmpty() ? doc.title : filePath);

  const lnk::ParseOptions options{encoding->currentData().toInt(),
                                  sizeLimit->currentData().toInt()};
  const QString effectiveName = filePath.isEmpty() ? doc.title : filePath;

  const bool isJL = (!filePath.isEmpty() && lnk::isJumpListFile(filePath)) ||
                    lnk::looksLikeJumpList(data);
  const bool isUrl = (!isJL) &&
                     ((!filePath.isEmpty() && lnk::isUrlFile(filePath)) ||
                      looksLikeUrlBytes(data));

  try {
    if (isJL) {
      doc.jumpList = lnk::parseJumpList(data, effectiveName, options);
      doc.isJumpList = true;
      doc.loaded = true;
      doc.selectedJumpEntry = doc.jumpList.entries.isEmpty() ? -1 : 0;
      doc.statusText =
          QStringLiteral("%1 · %2 %3 · %4 %5")
              .arg(doc.jumpList.format)
              .arg(doc.jumpList.entries.size())
              .arg(lnk::trText("entries"))
              .arg(data.size())
              .arg(lnk::trText("bytes"));
    } else if (isUrl) {
      const auto urlShortcut = lnk::parseUrl(data);
      doc.report = lnk::urlToReport(urlShortcut);
      doc.audit = lnk::auditUrl(urlShortcut, effectiveName);
      doc.isUrl = true;
      doc.loaded = true;
      doc.statusText = QStringLiteral("%1 · %2 %3")
                           .arg(lnk::trText("Internet Shortcut loaded"))
                           .arg(data.size())
                           .arg(lnk::trText("bytes"));
    } else {
      doc.report = lnk::parse(data, options);
      doc.audit = lnk::audit(doc.report, effectiveName, data);
      doc.loaded = true;
      doc.statusText = QStringLiteral("%1 · %2 %3")
                           .arg(lnk::trText("Shortcut loaded"))
                           .arg(data.size())
                           .arg(lnk::trText("bytes"));
      if (doc.report.trailingSize > 0) {
        doc.statusText +=
            QStringLiteral(" · %1: %2 %3")
                .arg(lnk::trText("Overlay"))
                .arg(doc.report.trailingSize)
                .arg(lnk::trText("bytes"));
      }
    }
  } catch (const std::exception &e) {
    doc.loaded = false;
    doc.statusText = QString::fromUtf8(e.what());
    if (doc.statusText.isEmpty())
      doc.statusText = lnk::trText("Failed to parse shortcut.");
  }

  renderCurrentDocument();
  if (doc.loaded && !filePath.isEmpty())
    emit fileOpened(filePath);
}

void InspectTab::renderCurrentDocument() {
  if (currentDoc < 0 || currentDoc >= docs.size())
    return;

  const auto &doc = docs[currentDoc];
  source->setText(doc.path.isEmpty() ? (doc.loaded ? doc.title : QString())
                                     : doc.path);

  if (!doc.loaded) {
    updatingSelection = true;
    tree->clear();
    hexView->clear();
    updatingSelection = false;
    summaryCard->setVisible(false);
    legacyBanner->setVisible(false);
    mappedBanner->setVisible(false);
    jumpListPanel->setVisible(false);
    emit statusMessage(doc.statusText);
    return;
  }

  if (doc.isJumpList) {
    updatingSelection = true;
    jumpListWidget->clear();
    const auto &jl = doc.jumpList;
    QString header = QStringLiteral("%1 · AppID: %2 · %3 %4")
                         .arg(jl.format,
                              jl.appId.isEmpty() ? lnk::trText("Unknown")
                                                 : jl.appId)
                         .arg(jl.entries.size())
                         .arg(lnk::trText("entries"));
    if (!jl.warnings.isEmpty()) {
      header += QStringLiteral(" · %1 %2")
                    .arg(jl.warnings.size())
                    .arg(lnk::trText("warning(s)"));
    }
    jumpListLabel->setText(header);

    for (const auto &entry : jl.entries) {
      QStringList parts;
      if (!entry.streamName.isEmpty())
        parts << entry.streamName;
      else if (!entry.category.isEmpty())
        parts << entry.category;

      const QString primary =
          !entry.report.link.target.isEmpty()
              ? entry.report.link.target
              : (!entry.pathHint.isEmpty() ? entry.pathHint
                                           : lnk::trText("Unresolved"));
      parts << primary;

      if (entry.accessCount > 0)
        parts << QStringLiteral("%1: %2")
                     .arg(lnk::trText("hits"))
                     .arg(entry.accessCount);
      if (!entry.hostname.isEmpty())
        parts << entry.hostname;
      if (!entry.lastAccessUtc.isEmpty())
        parts << entry.lastAccessUtc;
      if (!entry.error.isEmpty())
        parts << QStringLiteral("[%1]").arg(entry.error);

      jumpListWidget->addItem(parts.join(QStringLiteral("  ·  ")));
    }

    jumpListPanel->setVisible(true);
    if (doc.selectedJumpEntry >= 0 &&
        doc.selectedJumpEntry < jl.entries.size()) {
      jumpListWidget->setCurrentRow(doc.selectedJumpEntry);
      updatingSelection = false;
      const auto &entry = jl.entries[doc.selectedJumpEntry];
      if (!entry.error.isEmpty() && entry.report.sections.isEmpty()) {
        updatingSelection = true;
        tree->clear();
        hexView->setData(entry.lnkBytes);
        updatingSelection = false;
        summaryCard->setVisible(false);
        legacyBanner->setVisible(false);
        mappedBanner->setVisible(false);
        emit statusMessage(entry.error);
        return;
      }
      const auto entryAudit =
          lnk::audit(entry.report, entry.streamName, entry.lnkBytes);
      renderReport(entry.report, entryAudit, entry.lnkBytes, doc.path);
    } else {
      tree->clear();
      hexView->setData(doc.rawBytes);
      updatingSelection = false;
      summaryCard->setVisible(false);
      legacyBanner->setVisible(false);
      mappedBanner->setVisible(false);
    }
    emit statusMessage(doc.statusText);
    return;
  }

  jumpListPanel->setVisible(false);
  renderReport(doc.report, doc.audit, doc.rawBytes, doc.path);
  emit statusMessage(doc.statusText);
}

void InspectTab::renderReport(const lnk::Report &report,
                              const lnk::AuditReport &audit,
                              const QByteArray &rawBytes,
                              const QString & /*filePath*/) {
  updatingSelection = true;
  tree->clear();

  // First top-level item MUST be Target and selected for WindowTests compatibility.
  auto *targetItem = new QTreeWidgetItem(
      tree,
      {lnk::trText("Target"), report.link.target.isEmpty()
                                  ? lnk::trText("Unresolved")
                                  : report.link.target});
  auto boldFont = targetItem->font(0);
  boldFont.setBold(true);
  targetItem->setFont(0, boldFont);

  QList<HexRegion> hexRegions;
  bool hasOverlayRegion = false;

  for (int secIdx = 0; secIdx < report.sections.size(); ++secIdx) {
    const auto &section = report.sections[secIdx];
    const QColor regionColor = sectionRegionColor(section.title, secIdx);
    if (section.span.valid()) {
      hexRegions.append({section.span, regionColor, section.title});
      if (report.trailingOffset >= 0 &&
          section.span.offset == report.trailingOffset &&
          section.span.length == report.trailingSize)
        hasOverlayRegion = true;
    }

    auto *group = new QTreeWidgetItem(tree, {section.title});
    auto groupFont = group->font(0);
    groupFont.setBold(true);
    group->setFont(0, groupFont);
    setItemSpan(group, section.span);

    for (int i = 0; i < section.fields.size(); ++i) {
      const auto &[label, value] = section.fields[i];
      if (value.isEmpty())
        continue;
      auto *child = new QTreeWidgetItem(group, {label, value});
      const lnk::ByteSpan fieldSpan =
          (i < section.spans.size()) ? section.spans[i] : lnk::ByteSpan{};
      setItemSpan(child, fieldSpan);
      if (fieldSpan.valid()) {
        child->setToolTip(
            0, QStringLiteral("0x%1 (%2 %3)")
                   .arg(QString::number(fieldSpan.offset, 16)
                            .toUpper()
                            .rightJustified(8, QLatin1Char('0')))
                   .arg(fieldSpan.length)
                   .arg(lnk::trText("bytes")));
      }
    }
    if (group->childCount() == 0)
      delete group;
  }

  if (report.trailingOffset >= 0 && report.trailingSize > 0 &&
      !hasOverlayRegion) {
    hexRegions.append({{report.trailingOffset, report.trailingSize},
                       QColor(239, 68, 68, 64),
                       lnk::trText("Trailing Overlay")});
  }

  tree->expandAll();
  tree->resizeColumnToContents(1);
  tree->setCurrentItem(targetItem);

  hexView->setData(rawBytes, hexRegions);
  updatingSelection = false;

  // Summary & Risk Card
  summaryCard->setVisible(true);
  updateRiskBanner(audit);

  const QString effectiveCmd = lnk::effectiveCommand(report.link);
  QString cmdText = effectiveCmd;
  if (report.link.runAsAdmin || (report.flags & 0x00002000u))
    cmdText += QStringLiteral("  [%1]").arg(lnk::trText("Admin"));
  if (report.link.show == 7)
    cmdText += QStringLiteral("  [%1]").arg(lnk::trText("Minimized"));
  else if (report.link.show == 3)
    cmdText += QStringLiteral("  [%1]").arg(lnk::trText("Maximized"));
  cmdPreview->setText(cmdText);
  cmdPreview->setCursorPosition(0);
  copyCmdBtn->setEnabled(!effectiveCmd.isEmpty());

  const bool hasTarget = !report.link.target.isEmpty();
  editInGenBtn->setEnabled(hasTarget);
  const bool isUrlDoc =
      currentDoc >= 0 && currentDoc < docs.size() && docs[currentDoc].isUrl;
  sanitizeBtn->setVisible(!isUrlDoc);
  sanitizeBtn->setEnabled(hasTarget);
  exportOverlayBtn->setVisible(report.trailingSize > 0 &&
                               report.trailingOffset >= 0);

  updateLegacyBanner(report);
  updateMappedPathBanner(report);

  if (!filterEdit->text().isEmpty())
    applyTreeFilter(filterEdit->text());
}

void InspectTab::updateRiskBanner(const lnk::AuditReport &audit) {
  const QString levelText = localizedRiskName(audit.level);
  const QString color = riskColorHex(audit.level);

  QString badgeText;
  if (audit.level == lnk::RiskLevel::Clean && audit.findings.isEmpty()) {
    badgeText = QStringLiteral("%1 · %2")
                    .arg(levelText, lnk::trText("No security findings"));
  } else {
    badgeText = QStringLiteral("%1 (%2) · %3: %4")
                    .arg(levelText)
                    .arg(audit.score)
                    .arg(lnk::trText("Findings"))
                    .arg(audit.findings.size());
  }

  riskBadge->setText(badgeText);
  riskBadge->setStyleSheet(QStringLiteral(
                               "QLabel { background-color: %1; color: #ffffff; "
                               "font-weight: 600; padding: 3px 10px; "
                               "border-radius: 10px; }")
                               .arg(color));

  if (audit.findings.isEmpty()) {
    riskDetails->clear();
    riskDetails->setVisible(false);
    return;
  }

  QStringList lines;
  for (const auto &f : audit.findings) {
    const QString sevColor = riskColorHex(f.severity);
    const QString sevLabel = localizedRiskName(f.severity).toHtmlEscaped();
    QString line = QStringLiteral("<span style=\"color:%1;font-weight:600;\">[%2]</span> ")
                       .arg(sevColor, sevLabel);
    if (!f.ruleId.isEmpty())
      line += QStringLiteral("<b>%1</b> ").arg(f.ruleId.toHtmlEscaped());
    line += f.title.toHtmlEscaped();
    if (!f.detail.isEmpty())
      line += QStringLiteral(" — %1").arg(f.detail.toHtmlEscaped());
    lines << line;
  }
  riskDetails->setText(lines.join(QStringLiteral("<br/>")));
  riskDetails->setVisible(true);
}

void InspectTab::updateLegacyBanner(const lnk::Report &report) {
  // Remove previous candidate buttons and spacers (keep legacyLabel at index 0)
  while (legacyLayout->count() > 1) {
    QLayoutItem *item = legacyLayout->takeAt(1);
    if (item->widget() && item->widget() != legacyLabel)
      item->widget()->deleteLater();
    delete item;
  }

  if (!report.hasLegacyNonAscii || report.legacyCandidates.isEmpty()) {
    legacyLayout->addStretch(1);
    legacyBanner->setVisible(false);
    return;
  }

  const int activeCp = encoding->currentData().toInt();
  const int count = std::min<int>(3, report.legacyCandidates.size());
  for (int i = 0; i < count; ++i) {
    const auto &cand = report.legacyCandidates[i];
    QString preview = cand.preview;
    if (preview.size() > 28)
      preview = preview.left(27) + QStringLiteral("…");

    auto *btn = new QToolButton(legacyBanner);
    btn->setText(preview.isEmpty()
                     ? cand.label
                     : QStringLiteral("%1: \"%2\"").arg(cand.label, preview));
    if (cand.codePage == activeCp) {
      auto f = btn->font();
      f.setBold(true);
      btn->setFont(f);
    }

    const int cp = cand.codePage;
    connect(btn, &QToolButton::clicked, this, [this, cp] {
      int idx = encoding->findData(cp);
      if (idx < 0) {
        encoding->addItem(QStringLiteral("CP %1").arg(cp), cp);
        idx = encoding->count() - 1;
      }
      if (encoding->currentIndex() != idx)
        encoding->setCurrentIndex(idx);
    });
    legacyLayout->addWidget(btn);
  }

  legacyLayout->addStretch(1);
  legacyBanner->setVisible(true);
}

void InspectTab::updateMappedPathBanner(const lnk::Report &report) {
  currentMappedTarget.clear();
  currentMappedIcon.clear();

  const auto rules = lnk::loadPathRules();
  const auto mappedTarget = lnk::mapWindowsPath(report.link.target, rules);
  const auto mappedIcon = lnk::mapWindowsPath(report.link.icon, rules);

  if (!mappedTarget.matched && !mappedIcon.matched) {
    mappedBanner->setVisible(false);
    return;
  }

  QStringList lines;
  if (mappedTarget.matched) {
    currentMappedTarget = mappedTarget.localPath;
    lines << QStringLiteral("%1: %2 (%3)")
                 .arg(lnk::trText("Mapped target"), mappedTarget.localPath,
                      mappedTarget.exists ? lnk::trText("exists")
                                          : lnk::trText("not found"));
  }
  if (mappedIcon.matched) {
    currentMappedIcon = mappedIcon.localPath;
    lines << QStringLiteral("%1: %2 (%3)")
                 .arg(lnk::trText("Mapped icon"), mappedIcon.localPath,
                      mappedIcon.exists ? lnk::trText("exists")
                                        : lnk::trText("not found"));
  }

  mappedLabel->setText(lines.join(QLatin1Char('\n')));
  revealMappedBtn->setVisible(mappedTarget.matched);
  revealMappedBtn->setEnabled(mappedTarget.exists);
  previewMappedIconBtn->setVisible(mappedIcon.matched);
  previewMappedIconBtn->setEnabled(mappedIcon.exists);
  mappedBanner->setVisible(true);
}

void InspectTab::refreshPathMapping() {
  if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
    return;
  const auto &doc = docs[currentDoc];
  if (doc.isJumpList) {
    if (doc.selectedJumpEntry >= 0 &&
        doc.selectedJumpEntry < doc.jumpList.entries.size()) {
      updateMappedPathBanner(
          doc.jumpList.entries[doc.selectedJumpEntry].report);
    }
    return;
  }
  updateMappedPathBanner(doc.report);
}

void InspectTab::applyTreeFilter(const QString &filter) {
  const QString needle = filter.trimmed();
  for (int i = 0; i < tree->topLevelItemCount(); ++i) {
    auto *top = tree->topLevelItem(i);
    if (top->childCount() == 0) {
      const bool visible =
          needle.isEmpty() ||
          top->text(0).contains(needle, Qt::CaseInsensitive) ||
          top->text(1).contains(needle, Qt::CaseInsensitive);
      top->setHidden(!visible);
      continue;
    }

    const bool groupMatches =
        needle.isEmpty() || top->text(0).contains(needle, Qt::CaseInsensitive);
    bool anyChildVisible = false;
    for (int j = 0; j < top->childCount(); ++j) {
      auto *child = top->child(j);
      const bool childMatches =
          groupMatches ||
          child->text(0).contains(needle, Qt::CaseInsensitive) ||
          child->text(1).contains(needle, Qt::CaseInsensitive);
      child->setHidden(!childMatches);
      if (childMatches)
        anyChildVisible = true;
    }
    top->setHidden(!anyChildVisible && !groupMatches);
    if (!needle.isEmpty() && anyChildVisible)
      top->setExpanded(true);
  }
}

void InspectTab::onTreeItemSelected() {
  if (updatingSelection)
    return;
  auto *item = tree->currentItem();
  if (!item)
    return;

  auto span = itemSpan(item);
  if (!span.valid() && item->parent())
    span = itemSpan(item->parent());
  if (span.valid()) {
    updatingSelection = true;
    hexView->selectSpan(span, true);
    updatingSelection = false;
  }
}

void InspectTab::onHexByteClicked(qsizetype offset) {
  if (updatingSelection)
    return;

  QTreeWidgetItem *bestItem = nullptr;
  qsizetype bestLength = std::numeric_limits<qsizetype>::max();
  int bestDepth = -1;

  auto consider = [&](QTreeWidgetItem *item, int depth) {
    if (!item || item->isHidden())
      return;
    const auto span = itemSpan(item);
    if (span.contains(offset)) {
      if (span.length < bestLength ||
          (span.length == bestLength && depth > bestDepth)) {
        bestLength = span.length;
        bestDepth = depth;
        bestItem = item;
      }
    }
  };

  for (int i = 0; i < tree->topLevelItemCount(); ++i) {
    auto *top = tree->topLevelItem(i);
    consider(top, 0);
    for (int j = 0; j < top->childCount(); ++j)
      consider(top->child(j), 1);
  }

  if (bestItem) {
    updatingSelection = true;
    if (bestItem->parent())
      bestItem->parent()->setExpanded(true);
    tree->setCurrentItem(bestItem);
    tree->scrollToItem(bestItem, QAbstractItemView::PositionAtCenter);
    const auto span = itemSpan(bestItem);
    if (span.valid())
      hexView->selectSpan(span, false);
    updatingSelection = false;
  }
}

void InspectTab::saveSanitizedCopy() {
  if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
    return;
  const auto &doc = docs[currentDoc];
  lnk::Shortcut shortcut;
  if (doc.isJumpList) {
    if (doc.selectedJumpEntry < 0 ||
        doc.selectedJumpEntry >= doc.jumpList.entries.size())
      return;
    shortcut = doc.jumpList.entries[doc.selectedJumpEntry].report.link;
  } else {
    shortcut = doc.report.link;
  }

  QByteArray cleanBytes;
  try {
    cleanBytes = lnk::generate(shortcut);
  } catch (const std::exception &e) {
    QMessageBox::warning(this, lnk::trText("Cannot sanitize shortcut"),
                         QString::fromUtf8(e.what()));
    return;
  }

  QString suggested = QStringLiteral("sanitized.lnk");
  if (!doc.path.isEmpty()) {
    const QFileInfo fi(doc.path);
    suggested =
        fi.dir().filePath(fi.completeBaseName() + QStringLiteral("_sanitized.lnk"));
  }

  QFileDialog dialog(this, lnk::trText("Save sanitized shortcut"), suggested,
                     lnk::trText("Shortcuts (*.lnk)"));
  dialog.setAcceptMode(QFileDialog::AcceptSave);
  dialog.setOption(QFileDialog::DontResolveSymlinks);
  dialog.setDefaultSuffix(QStringLiteral("lnk"));
  if (!dialog.exec())
    return;

  const QString outPath = dialog.selectedFiles().first();
  QSaveFile output(outPath);
  if (!output.open(QIODevice::WriteOnly) ||
      output.write(cleanBytes) != cleanBytes.size() || !output.commit()) {
    QMessageBox::critical(this, lnk::trText("Save failed"),
                          output.errorString());
    return;
  }
  emit statusMessage(
      QStringLiteral("%1: %2").arg(lnk::trText("Sanitized copy saved"), outPath));
}

void InspectTab::exportReport() {
  if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
    return;
  const auto &doc = docs[currentDoc];

  QString baseName = QStringLiteral("report");
  QString dirPath;
  if (!doc.path.isEmpty()) {
    const QFileInfo fi(doc.path);
    baseName = fi.completeBaseName();
    dirPath = fi.absolutePath();
  }
  const QString defaultFile =
      dirPath.isEmpty() ? (baseName + QStringLiteral(".json"))
                        : QDir(dirPath).filePath(baseName + QStringLiteral(".json"));

  QString selectedFilter;
  const QString outPath = QFileDialog::getSaveFileName(
      this, lnk::trText("Export report"), defaultFile,
      lnk::trText("JSON report (*.json);;Markdown report (*.md)"),
      &selectedFilter);
  if (outPath.isEmpty())
    return;

  const bool asMarkdown =
      outPath.endsWith(QStringLiteral(".md"), Qt::CaseInsensitive) ||
      selectedFilter.contains(QStringLiteral(".md"));

  QByteArray payload;
  if (doc.isJumpList) {
    if (asMarkdown && doc.selectedJumpEntry >= 0 &&
        doc.selectedJumpEntry < doc.jumpList.entries.size()) {
      const auto &entry = doc.jumpList.entries[doc.selectedJumpEntry];
      const auto audit =
          lnk::audit(entry.report, entry.streamName, entry.lnkBytes);
      payload = lnk::toMarkdown(entry.report, audit, entry.streamName).toUtf8();
    } else {
      payload = lnk::jumpListToJson(doc.jumpList);
    }
  } else {
    const QString name = doc.path.isEmpty() ? doc.title : doc.path;
    payload = asMarkdown ? lnk::toMarkdown(doc.report, doc.audit, name).toUtf8()
                         : lnk::toJson(doc.report, doc.audit, name);
  }

  QSaveFile out(outPath);
  if (!out.open(QIODevice::WriteOnly) || out.write(payload) != payload.size() ||
      !out.commit()) {
    QMessageBox::warning(this, lnk::trText("Export failed"), out.errorString());
    return;
  }
  emit statusMessage(
      QStringLiteral("%1: %2").arg(lnk::trText("Report exported"), outPath));
}

void InspectTab::exportOverlay() {
  if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
    return;
  const auto &doc = docs[currentDoc];
  const lnk::Report *activeReport = &doc.report;
  const QByteArray *activeBytes = &doc.rawBytes;
  if (doc.isJumpList) {
    if (doc.selectedJumpEntry < 0 ||
        doc.selectedJumpEntry >= doc.jumpList.entries.size())
      return;
    activeReport = &doc.jumpList.entries[doc.selectedJumpEntry].report;
    activeBytes = &doc.jumpList.entries[doc.selectedJumpEntry].lnkBytes;
  }

  if (activeReport->trailingOffset < 0 || activeReport->trailingSize <= 0 ||
      activeReport->trailingOffset + activeReport->trailingSize >
          activeBytes->size())
    return;

  const QByteArray overlay =
      activeBytes->mid(activeReport->trailingOffset, activeReport->trailingSize);

  QString suggested = QStringLiteral("overlay.bin");
  if (!doc.path.isEmpty()) {
    const QFileInfo fi(doc.path);
    suggested = fi.dir().filePath(fi.completeBaseName() +
                                  QStringLiteral("_overlay.bin"));
  }

  const QString outPath = QFileDialog::getSaveFileName(
      this, lnk::trText("Export trailing overlay"), suggested,
      lnk::trText("Binary data (*.bin);;All files (*)"));
  if (outPath.isEmpty())
    return;

  QSaveFile out(outPath);
  if (!out.open(QIODevice::WriteOnly) || out.write(overlay) != overlay.size() ||
      !out.commit()) {
    QMessageBox::warning(this, lnk::trText("Export failed"), out.errorString());
    return;
  }
  emit statusMessage(QStringLiteral("%1 (%2 %3): %4")
                         .arg(lnk::trText("Overlay exported"))
                         .arg(overlay.size())
                         .arg(lnk::trText("bytes"), outPath));
}

void InspectTab::copyEffectiveCommand() {
  if (currentDoc < 0 || currentDoc >= docs.size() || !docs[currentDoc].loaded)
    return;
  const auto &doc = docs[currentDoc];
  QString cmd;
  if (doc.isJumpList) {
    if (doc.selectedJumpEntry >= 0 &&
        doc.selectedJumpEntry < doc.jumpList.entries.size()) {
      cmd = lnk::effectiveCommand(
          doc.jumpList.entries[doc.selectedJumpEntry].report.link);
    }
  } else {
    cmd = lnk::effectiveCommand(doc.report.link);
  }
  if (cmd.isEmpty())
    cmd = cmdPreview->text();
  if (!cmd.isEmpty()) {
    QApplication::clipboard()->setText(cmd);
    emit statusMessage(lnk::trText("Command copied to clipboard."));
  }
}

void InspectTab::openIconBrowser() {
  const QString path = QFileDialog::getOpenFileName(
      this, lnk::trText("Choose a local icon source"), {},
      lnk::trText(
          "Icon sources (*.ico *.exe *.dll *.ICO *.EXE *.DLL);;All files (*)"),
      nullptr, QFileDialog::DontResolveSymlinks);
  if (path.isEmpty())
    return;

  qint32 initialIndex = 0;
  if (currentDoc >= 0 && currentDoc < docs.size() && docs[currentDoc].loaded) {
    const auto &doc = docs[currentDoc];
    if (doc.isJumpList && doc.selectedJumpEntry >= 0 &&
        doc.selectedJumpEntry < doc.jumpList.entries.size()) {
      initialIndex =
          doc.jumpList.entries[doc.selectedJumpEntry].report.link.iconIndex;
    } else {
      initialIndex = doc.report.link.iconIndex;
    }
  }
  IconBrowserDialog dialog(path, initialIndex, false, this);
  dialog.exec();
}

void InspectTab::retranslateUi() {
  source->setPlaceholderText(lnk::trText(
      "Drop a shortcut, .url or Jump List here, or enter a path and press Return"));
  browseBtn->setText(lnk::trText("Open…"));
  encodingLabel->setText(lnk::trText("Legacy encoding"));
  limitLabel->setText(lnk::trText("Read limit"));

  static constexpr struct {
    int codePage;
    const char *label;
  } kEncodings[] = {
      {1252, "Western (1252)"},  {936, "GBK (936)"},
      {950, "Big5 (950)"},       {932, "Japanese (932)"},
      {949, "Korean (949)"},     {1251, "Cyrillic (1251)"},
      {65001, "UTF-8"},          {28591, "Latin-1"},
  };
  for (const auto &enc : kEncodings) {
    if (const int idx = encoding->findData(enc.codePage); idx >= 0)
      encoding->setItemText(idx, lnk::trText(enc.label));
  }

  filterEdit->setPlaceholderText(lnk::trText("Filter fields…"));
  hexToggleBtn->setText(lnk::trText("Hex view"));
  hexToggleBtn->setToolTip(lnk::trText("Hex view"));

  cmdTitleLabel->setText(lnk::trText("Effective command"));
  copyCmdBtn->setText(lnk::trText("Copy command"));
  copyCmdBtn->setToolTip(lnk::trText("Copy command"));
  editInGenBtn->setText(lnk::trText("Edit in Generate"));
  sanitizeBtn->setText(lnk::trText("Save sanitized…"));
  sanitizeBtn->setToolTip(lnk::trText(
      "Create a clean .lnk without tracker metadata or trailing overlay"));
  exportReportBtn->setText(lnk::trText("Export report…"));
  exportOverlayBtn->setText(lnk::trText("Export overlay…"));
  exportOverlayBtn->setToolTip(
      lnk::trText("Save appended trailing bytes safely to a file"));

  legacyLabel->setText(lnk::trText("Legacy encoding candidates:"));
  revealMappedBtn->setText(lnk::trText("Reveal mapped target"));
  previewMappedIconBtn->setText(lnk::trText("Preview mapped icon"));

  tree->setHeaderLabels({lnk::trText("Field"), lnk::trText("Value")});
  previewIconBtn->setText(lnk::trText("Preview local icon…"));
  copyValueBtn->setText(lnk::trText("Copy value"));

  // Refresh dynamic banners & empty tab label if needed
  for (int i = 0; i < docs.size(); ++i) {
    if (!docs[i].loaded && docs[i].path.isEmpty()) {
      docs[i].title = lnk::trText("Untitled");
      docTabs->setTabText(i, docs[i].title);
    }
  }
  if (currentDoc >= 0 && currentDoc < docs.size() && docs[currentDoc].loaded) {
    renderCurrentDocument();
  }
}
