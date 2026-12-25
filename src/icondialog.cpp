#include "icondialog.h"
#include "i18n.h"
#include <QColor>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QStringList>
#include <QVBoxLayout>
#include <algorithm>
#include <climits>
#include <exception>

namespace {

constexpr int kPreviewBoxSize = 256;
constexpr int kCheckerTileSize = 12;

QPixmap renderCheckerboardPreview(const QImage &image, qreal dpr) {
  const qreal scale = qMax<qreal>(1.0, dpr);
  const int px = qRound(kPreviewBoxSize * scale);
  QPixmap canvas(px, px);
  canvas.setDevicePixelRatio(scale);
  canvas.fill(Qt::transparent);

  QPainter painter(&canvas);
  painter.setRenderHint(QPainter::SmoothPixmapTransform, true);

  const QColor lightTile(0xef, 0xef, 0xef);
  const QColor darkTile(0xd6, 0xd6, 0xd6);
  for (int y = 0; y < kPreviewBoxSize; y += kCheckerTileSize) {
    for (int x = 0; x < kPreviewBoxSize; x += kCheckerTileSize) {
      const int w = qMin(kCheckerTileSize, kPreviewBoxSize - x);
      const int h = qMin(kCheckerTileSize, kPreviewBoxSize - y);
      const bool even = ((x / kCheckerTileSize) + (y / kCheckerTileSize)) % 2 == 0;
      painter.fillRect(x, y, w, h, even ? lightTile : darkTile);
    }
  }

  QImage scaled = image.scaled(px, px, Qt::KeepAspectRatio,
                               Qt::SmoothTransformation);
  scaled.setDevicePixelRatio(scale);
  const int logicalW = qRound(scaled.width() / scale);
  const int logicalH = qRound(scaled.height() / scale);
  const int dx = (kPreviewBoxSize - logicalW) / 2;
  const int dy = (kPreviewBoxSize - logicalH) / 2;
  painter.drawImage(dx, dy, scaled);

  painter.setPen(QColor(0, 0, 0, 45));
  painter.drawRect(0, 0, kPreviewBoxSize - 1, kPreviewBoxSize - 1);
  painter.end();
  return canvas;
}

QIcon makeThumbnailIcon(const QImage &image, int boxSize) {
  if (image.isNull())
    return {};
  return QIcon(QPixmap::fromImage(
      image.scaled(boxSize, boxSize, Qt::KeepAspectRatio,
                   Qt::SmoothTransformation)));
}

int findGroupRow(const QList<lnk::IconGroupInfo> &groups, qint32 index) {
  if (index >= 0) {
    for (int i = 0; i < groups.size(); ++i) {
      if (groups[i].index == index)
        return i;
    }
    return -1;
  }
  const qint64 targetId = -qint64(index);
  for (int i = 0; i < groups.size(); ++i) {
    if (groups[i].resourceId != 0 && qint64(groups[i].resourceId) == targetId)
      return i;
  }
  return -1;
}

qint64 frameRank(const lnk::IconFrame &frame) {
  const int w = frame.width > 0 ? frame.width : frame.image.width();
  const int h = frame.height > 0 ? frame.height : frame.image.height();
  const int bpp = frame.bitCount > 0 ? frame.bitCount : frame.image.depth();
  return qint64(w) * qint64(h) * 256 + qMin(bpp, 255);
}

} // namespace

IconBrowserDialog::IconBrowserDialog(const QString &filePath,
                                     qint32 initialIndex,
                                     bool allowUseInGenerate, QWidget *parent)
    : QDialog(parent), sourcePath(filePath), currentIndex(initialIndex) {
  const QString fileName = QFileInfo(sourcePath).fileName();
  setWindowTitle(
      fileName.isEmpty()
          ? lnk::trText("Icon browser")
          : QStringLiteral("%1 — %2").arg(lnk::trText("Icon browser"),
                                          fileName));
  resize(820, 560);
  setMinimumSize(640, 440);

  auto *root = new QVBoxLayout(this);
  root->setContentsMargins(16, 16, 16, 16);
  root->setSpacing(12);

  auto *topRow = new QHBoxLayout;
  auto *fileLabel = new QLabel(fileName.isEmpty() ? sourcePath : fileName, this);
  fileLabel->setToolTip(sourcePath);
  fileLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
  auto fileFont = fileLabel->font();
  fileFont.setBold(true);
  fileLabel->setFont(fileFont);

  auto *indexLabel =
      new QLabel(lnk::trText("Group index or negative ID"), this);
  indexSpin = new QSpinBox(this);
  indexSpin->setRange(INT_MIN, INT_MAX);
  indexSpin->setKeyboardTracking(false);
  indexSpin->setValue(initialIndex);
  indexSpin->setEnabled(
      !sourcePath.endsWith(QStringLiteral(".ico"), Qt::CaseInsensitive));

  topRow->addWidget(fileLabel, 1);
  topRow->addWidget(indexLabel);
  topRow->addWidget(indexSpin);
  root->addLayout(topRow);

  auto *splitter = new QSplitter(Qt::Horizontal, this);

  auto *leftPane = new QWidget(splitter);
  auto *leftLayout = new QVBoxLayout(leftPane);
  leftLayout->setContentsMargins(0, 0, 0, 0);
  leftLayout->setSpacing(6);
  auto *groupsTitle = new QLabel(lnk::trText("Icon groups"), leftPane);
  groupList = new QListWidget(leftPane);
  groupList->setViewMode(QListView::IconMode);
  groupList->setIconSize(QSize(48, 48));
  groupList->setGridSize(QSize(92, 86));
  groupList->setResizeMode(QListView::Adjust);
  groupList->setMovement(QListView::Static);
  groupList->setUniformItemSizes(true);
  groupList->setWordWrap(true);
  groupList->setSelectionMode(QAbstractItemView::SingleSelection);
  groupList->setMinimumWidth(260);
  leftLayout->addWidget(groupsTitle);
  leftLayout->addWidget(groupList, 1);

  auto *rightPane = new QWidget(splitter);
  auto *rightLayout = new QVBoxLayout(rightPane);
  rightLayout->setContentsMargins(0, 0, 0, 0);
  rightLayout->setSpacing(8);

  previewLabel = new QLabel(rightPane);
  previewLabel->setMinimumSize(272, 272);
  previewLabel->setAlignment(Qt::AlignCenter);
  previewLabel->setWordWrap(true);
  previewLabel->setFrameShape(QFrame::StyledPanel);

  metaLabel = new QLabel(rightPane);
  metaLabel->setAlignment(Qt::AlignCenter);
  metaLabel->setWordWrap(true);

  auto *framesTitle = new QLabel(lnk::trText("Available frames"), rightPane);
  frameList = new QListWidget(rightPane);
  frameList->setSelectionMode(QAbstractItemView::SingleSelection);
  frameList->setIconSize(QSize(24, 24));
  frameList->setMinimumHeight(110);

  rightLayout->addWidget(previewLabel, 1);
  rightLayout->addWidget(metaLabel);
  rightLayout->addWidget(framesTitle);
  rightLayout->addWidget(frameList);

  splitter->addWidget(leftPane);
  splitter->addWidget(rightPane);
  splitter->setStretchFactor(0, 3);
  splitter->setStretchFactor(1, 2);
  root->addWidget(splitter, 1);

  auto *buttons = new QHBoxLayout;
  exportBtn = new QPushButton(lnk::trText("Export PNG…"), this);
  exportBtn->setEnabled(false);
  buttons->addWidget(exportBtn);
  buttons->addStretch();

  if (allowUseInGenerate) {
    useBtn = new QPushButton(lnk::trText("Use in Generate"), this);
    useBtn->setDefault(true);
    useBtn->setEnabled(false);
    buttons->addWidget(useBtn);
    connect(useBtn, &QPushButton::clicked, this, [this] {
      useRequested = true;
      accept();
    });
  }

  auto *closeBtn = new QPushButton(lnk::trText("Close"), this);
  buttons->addWidget(closeBtn);
  connect(closeBtn, &QPushButton::clicked, this, &QDialog::reject);
  root->addLayout(buttons);

  connect(groupList, &QListWidget::currentRowChanged, this, [this](int row) {
    if (row < 0 || row >= groups.size())
      return;
    const qint32 idx = groups[row].index;
    {
      QSignalBlocker block(indexSpin);
      indexSpin->setValue(idx);
    }
    loadFramesForIndex(idx);
  });

  if (allowUseInGenerate) {
    connect(groupList, &QListWidget::itemDoubleClicked, this,
            [this](QListWidgetItem *) {
              if (!currentImage.isNull()) {
                useRequested = true;
                accept();
              }
            });
  }

  connect(indexSpin, &QSpinBox::valueChanged, this, [this](int val) {
    {
      QSignalBlocker block(groupList);
      const int row = findGroupRow(groups, val);
      if (row >= 0) {
        groupList->setCurrentRow(row);
        groupList->scrollToItem(groupList->item(row));
      } else {
        groupList->clearSelection();
        groupList->setCurrentRow(-1);
      }
    }
    loadFramesForIndex(val);
  });

  connect(frameList, &QListWidget::currentRowChanged, this, [this](int row) {
    if (row >= 0)
      showFrame(row);
  });

  connect(exportBtn, &QPushButton::clicked, this,
          &IconBrowserDialog::exportCurrentPng);

  loadGroups();
  {
    QSignalBlocker block(groupList);
    const int initialRow = findGroupRow(groups, initialIndex);
    if (initialRow >= 0) {
      groupList->setCurrentRow(initialRow);
      groupList->scrollToItem(groupList->item(initialRow));
    }
  }
  loadFramesForIndex(initialIndex);
}

void IconBrowserDialog::loadGroups() {
  groups.clear();
  {
    QSignalBlocker block(groupList);
    groupList->clear();
  }

  try {
    groups = lnk::listIcons(sourcePath);
  } catch (const std::exception &) {
    groups.clear();
    return;
  }

  QSignalBlocker block(groupList);
  groupList->setUpdatesEnabled(false);
  for (const auto &group : groups) {
    const QString label =
        group.resourceId != 0
            ? QStringLiteral("#%1 (%2)").arg(group.index).arg(group.resourceId)
            : QStringLiteral("#%1").arg(group.index);
    auto *item =
        new QListWidgetItem(makeThumbnailIcon(group.preview, 48), label);
    item->setTextAlignment(Qt::AlignHCenter | Qt::AlignTop);
    item->setData(Qt::UserRole, group.index);
    item->setData(Qt::UserRole + 1, group.resourceId);

    QStringList tipLines;
    tipLines << QStringLiteral("%1 #%2")
                    .arg(lnk::trText("Group"))
                    .arg(group.index);
    if (group.resourceId != 0) {
      tipLines << QStringLiteral("%1: %2")
                      .arg(lnk::trText("Resource ID"))
                      .arg(group.resourceId);
    }
    tipLines << QStringLiteral("%1: %2")
                    .arg(lnk::trText("Frames"))
                    .arg(group.frameCount);
    if (!group.sizesSummary.isEmpty()) {
      tipLines << QStringLiteral("%1: %2")
                      .arg(lnk::trText("Sizes"), group.sizesSummary);
    }
    item->setToolTip(tipLines.join(QLatin1Char('\n')));
    groupList->addItem(item);
  }
  groupList->setUpdatesEnabled(true);
}

void IconBrowserDialog::loadFramesForIndex(qint32 index) {
  currentIndex = index;
  frames.clear();
  currentImage = {};
  {
    QSignalBlocker block(frameList);
    frameList->clear();
  }

  try {
    frames = lnk::readIconFrames(sourcePath, index);
  } catch (const std::exception &e) {
    previewLabel->setPixmap({});
    previewLabel->setText(QString::fromUtf8(e.what()));
    metaLabel->clear();
    exportBtn->setEnabled(false);
    if (useBtn)
      useBtn->setEnabled(false);
    return;
  }

  if (frames.isEmpty()) {
    previewLabel->setPixmap({});
    previewLabel->setText(lnk::trText("No icon frames found."));
    metaLabel->clear();
    exportBtn->setEnabled(false);
    if (useBtn)
      useBtn->setEnabled(false);
    return;
  }

  std::stable_sort(frames.begin(), frames.end(),
                   [](const lnk::IconFrame &a, const lnk::IconFrame &b) {
                     return frameRank(a) > frameRank(b);
                   });

  {
    QSignalBlocker block(frameList);
    for (const auto &frame : frames) {
      const int w = frame.width > 0 ? frame.width : frame.image.width();
      const int h = frame.height > 0 ? frame.height : frame.image.height();
      const int bpp =
          frame.bitCount > 0 ? frame.bitCount : frame.image.depth();
      const QString text =
          QStringLiteral("%1×%2 · %3-bit").arg(w).arg(h).arg(bpp);
      auto *item = new QListWidgetItem(makeThumbnailIcon(frame.image, 24), text);
      frameList->addItem(item);
    }
    frameList->setCurrentRow(0);
  }
  showFrame(0);
}

void IconBrowserDialog::showFrame(int frameRow) {
  if (frameRow < 0 || frameRow >= frames.size() ||
      frames[frameRow].image.isNull()) {
    currentImage = {};
    previewLabel->setPixmap({});
    previewLabel->setText(lnk::trText("Unable to decode icon frame."));
    metaLabel->clear();
    exportBtn->setEnabled(false);
    if (useBtn)
      useBtn->setEnabled(false);
    return;
  }

  const auto &frame = frames[frameRow];
  currentImage = frame.image;
  previewLabel->setText({});
  previewLabel->setPixmap(
      renderCheckerboardPreview(currentImage, devicePixelRatioF()));

  const int w = frame.width > 0 ? frame.width : currentImage.width();
  const int h = frame.height > 0 ? frame.height : currentImage.height();
  const int bpp = frame.bitCount > 0 ? frame.bitCount : currentImage.depth();

  QStringList metaParts;
  metaParts << QStringLiteral("%1×%2").arg(w).arg(h);
  metaParts << QStringLiteral("%1-bit").arg(bpp);

  const int groupRow = findGroupRow(groups, currentIndex);
  if (groupRow >= 0) {
    const auto &g = groups[groupRow];
    metaParts << QStringLiteral("%1 #%2").arg(lnk::trText("Group")).arg(g.index);
    if (g.resourceId != 0)
      metaParts << QStringLiteral("ID %1").arg(g.resourceId);
  } else if (currentIndex >= 0) {
    metaParts
        << QStringLiteral("%1 #%2").arg(lnk::trText("Group")).arg(currentIndex);
  } else {
    metaParts << QStringLiteral("ID %1").arg(-qint64(currentIndex));
  }

  metaLabel->setText(metaParts.join(QStringLiteral(" · ")));
  exportBtn->setEnabled(true);
  if (useBtn)
    useBtn->setEnabled(true);
}

void IconBrowserDialog::exportCurrentPng() {
  if (currentImage.isNull())
    return;

  const QString baseName = QFileInfo(sourcePath).completeBaseName();
  const QString suggestedName =
      baseName.isEmpty()
          ? QStringLiteral("icon.png")
          : QStringLiteral("%1_%2_%3x%4.png")
                .arg(baseName)
                .arg(currentIndex)
                .arg(currentImage.width())
                .arg(currentImage.height());

  const QString outPath = QFileDialog::getSaveFileName(
      this, lnk::trText("Export icon"), suggestedName,
      QStringLiteral("PNG (*.png)"));
  if (outPath.isEmpty())
    return;

  QSaveFile file(outPath);
  if (!file.open(QIODevice::WriteOnly)) {
    QMessageBox::warning(this, lnk::trText("Export failed"),
                         file.errorString());
    return;
  }
  if (!currentImage.save(&file, "PNG")) {
    QMessageBox::warning(
        this, lnk::trText("Export failed"),
        file.errorString().isEmpty() ? lnk::trText("Could not encode PNG image.")
                                     : file.errorString());
    return;
  }
  if (!file.commit()) {
    QMessageBox::warning(this, lnk::trText("Export failed"),
                         file.errorString());
  }
}
