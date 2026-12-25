#include "hexview.h"
#include "i18n.h"
#include <QFontDatabase>
#include <QFontMetrics>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QResizeEvent>
#include <QScrollBar>
#include <algorithm>

namespace {
constexpr int kLeftMargin = 10;
constexpr int kTopMargin = 6;
constexpr int kOffsetCols = 8;
constexpr int kHexStartCol = kOffsetCols + 2; // 8 offset + 2 spaces
constexpr int kAsciiPipeCol = 60;  // 10 + 16*3 + 1 extra gap + 1 trailing space
constexpr int kAsciiStartCol = 61; // after '|'
constexpr int kTotalCols = 78;     // through closing '|'

int hexColumnForByte(int byteInLine) {
  return kHexStartCol + byteInLine * 3 + (byteInLine >= 8 ? 1 : 0);
}
} // namespace

HexView::HexView(QWidget *parent) : QAbstractScrollArea(parent) {
  QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
  if (mono.pointSize() <= 0)
    mono.setPointSize(11);
  setFont(mono);

  QFontMetrics fm(font());
  charWidth = std::max(1, fm.horizontalAdvance(QLatin1Char('0')));
  lineHeight = std::max(1, fm.height() + 4);

  setFrameShape(QFrame::StyledPanel);
  viewport()->setBackgroundRole(QPalette::Base);
  viewport()->setAutoFillBackground(true);
  viewport()->setCursor(Qt::PointingHandCursor);
  setMinimumWidth(240);

  // Vertical scrollbar uses line units, so repaint viewport cleanly on scroll.
  connect(verticalScrollBar(), &QScrollBar::valueChanged, viewport(),
          qOverload<>(&QWidget::update));
  connect(horizontalScrollBar(), &QScrollBar::valueChanged, viewport(),
          qOverload<>(&QWidget::update));

  updateScrollbars();
}

void HexView::setData(const QByteArray &data,
                      const QList<HexRegion> &newRegions) {
  bytes = data;
  regions = newRegions;
  selection = {};
  verticalScrollBar()->setValue(0);
  horizontalScrollBar()->setValue(0);
  updateScrollbars();
  viewport()->update();
}

void HexView::clear() {
  bytes.clear();
  regions.clear();
  selection = {};
  verticalScrollBar()->setValue(0);
  horizontalScrollBar()->setValue(0);
  updateScrollbars();
  viewport()->update();
}

void HexView::selectSpan(lnk::ByteSpan span, bool scrollTo) {
  if (!span.valid() || bytes.isEmpty()) {
    selection = {};
    viewport()->update();
    return;
  }
  selection = span;
  if (scrollTo) {
    const qsizetype displaySize = std::min(bytes.size(), maxDisplayBytes);
    const qsizetype targetByte =
        std::min(selection.offset, std::max<qsizetype>(0, displaySize - 1));
    const int targetLine = static_cast<int>(targetByte / bytesPerLine);
    const int visibleLines =
        std::max(1, (viewport()->height() - kTopMargin * 2) / lineHeight);
    const int desiredLine = std::max(0, targetLine - visibleLines / 3);
    verticalScrollBar()->setValue(
        std::clamp(desiredLine, 0, verticalScrollBar()->maximum()));
  }
  viewport()->update();
}

void HexView::updateScrollbars() {
  const qsizetype displaySize = std::min(bytes.size(), maxDisplayBytes);
  const bool truncated = bytes.size() > maxDisplayBytes;
  int totalLines =
      displaySize > 0
          ? static_cast<int>((displaySize + bytesPerLine - 1) / bytesPerLine)
          : 0;
  if (truncated)
    totalLines += 2; // blank separator + truncation footer

  const int visibleLines =
      std::max(1, (viewport()->height() - kTopMargin * 2) / lineHeight);
  verticalScrollBar()->setPageStep(visibleLines);
  verticalScrollBar()->setSingleStep(1);
  verticalScrollBar()->setRange(0, std::max(0, totalLines - visibleLines));

  const int contentWidth = kLeftMargin * 2 + kTotalCols * charWidth;
  horizontalScrollBar()->setPageStep(viewport()->width());
  horizontalScrollBar()->setSingleStep(charWidth * 4);
  horizontalScrollBar()->setRange(
      0, std::max(0, contentWidth - viewport()->width()));
}

QColor HexView::regionColorAt(qsizetype offset) const {
  QColor best;
  qsizetype bestLength = -1;
  for (const auto &region : regions) {
    if (region.span.contains(offset)) {
      if (bestLength < 0 || region.span.length < bestLength) {
        bestLength = region.span.length;
        best = region.color;
      }
    }
  }
  if (best.isValid() && best.alpha() == 255)
    best.setAlpha(48);
  return best;
}

qsizetype HexView::byteAtPosition(const QPoint &pos) const {
  if (bytes.isEmpty())
    return -1;
  const qsizetype displaySize = std::min(bytes.size(), maxDisplayBytes);
  const int y = pos.y() - kTopMargin;
  if (y < 0)
    return -1;

  const int line = verticalScrollBar()->value() + y / lineHeight;
  const qsizetype lineOffset = static_cast<qsizetype>(line) * bytesPerLine;
  if (lineOffset < 0 || lineOffset >= displaySize)
    return -1;

  const int x = pos.x() + horizontalScrollBar()->value() - kLeftMargin;
  if (x < 0)
    return -1;
  const int col = x / charWidth;

  int byteInLine = -1;
  if (col >= kHexStartCol && col < kHexStartCol + 24) {
    // Bytes 0..7 (cols 10..33)
    byteInLine = (col - kHexStartCol) / 3;
  } else if (col >= kHexStartCol + 25 && col < kHexStartCol + 48) {
    // Bytes 8..15 (cols 35..57)
    byteInLine = 8 + (col - (kHexStartCol + 25)) / 3;
  } else if (col >= kAsciiStartCol && col < kAsciiStartCol + bytesPerLine) {
    byteInLine = col - kAsciiStartCol;
  }

  if (byteInLine < 0 || byteInLine >= bytesPerLine)
    return -1;
  const qsizetype offset = lineOffset + byteInLine;
  return offset < displaySize ? offset : -1;
}

void HexView::paintEvent(QPaintEvent * /*event*/) {
  QPainter painter(viewport());
  painter.setFont(font());
  painter.fillRect(viewport()->rect(), palette().base());

  if (bytes.isEmpty()) {
    painter.setPen(palette().color(QPalette::PlaceholderText));
    painter.drawText(viewport()->rect(), Qt::AlignCenter,
                     lnk::trText("No binary data"));
    return;
  }

  const qsizetype displaySize = std::min(bytes.size(), maxDisplayBytes);
  const bool truncated = bytes.size() > maxDisplayBytes;
  const int dataLines =
      static_cast<int>((displaySize + bytesPerLine - 1) / bytesPerLine);

  const int firstLine = verticalScrollBar()->value();
  const int visibleLines = viewport()->height() / lineHeight + 2;
  const int lastLine = std::min(dataLines, firstLine + visibleLines);

  const int xOrigin = kLeftMargin - horizontalScrollBar()->value();
  const QFontMetrics fm = painter.fontMetrics();
  const int textBaseline = (lineHeight - fm.height()) / 2 + fm.ascent();

  const QColor textColor = palette().color(QPalette::Text);
  QColor mutedColor = palette().color(QPalette::PlaceholderText);
  if (mutedColor.alpha() == 0) {
    mutedColor = textColor;
    mutedColor.setAlpha(140);
  }
  const QColor pipeColor = palette().color(QPalette::Mid);
  const QColor selBg = palette().color(QPalette::Highlight);
  const QColor selFg = palette().color(QPalette::HighlightedText);

  static constexpr char kHexDigits[] = "0123456789ABCDEF";

  for (int line = firstLine; line < lastLine; ++line) {
    const int y = kTopMargin + (line - firstLine) * lineHeight;
    const qsizetype lineOffset = static_cast<qsizetype>(line) * bytesPerLine;
    const int count =
        static_cast<int>(std::min<qsizetype>(bytesPerLine, displaySize - lineOffset));

    // Offset column (8 uppercase hex digits)
    painter.setPen(mutedColor);
    const QString offsetText =
        QString::asprintf("%08llX", static_cast<unsigned long long>(lineOffset));
    painter.drawText(xOrigin, y + textBaseline, offsetText);

    // Precompute per-byte colors/selection for smooth contiguous bands
    QColor regColors[bytesPerLine];
    bool isSelected[bytesPerLine] = {};
    for (int i = 0; i < count; ++i) {
      const qsizetype pos = lineOffset + i;
      regColors[i] = regionColorAt(pos);
      isSelected[i] = selection.contains(pos);
    }

    // Pass 1: Region background tints and active selection highlights
    for (int i = 0; i < count; ++i) {
      const int hx = xOrigin + hexColumnForByte(i) * charWidth;
      const int ax = xOrigin + (kAsciiStartCol + i) * charWidth;

      if (regColors[i].isValid()) {
        int hexW = 2 * charWidth;
        if (i + 1 < count && regColors[i + 1] == regColors[i])
          hexW += (i == 7 ? 2 : 1) * charWidth;
        painter.fillRect(hx, y, hexW, lineHeight, regColors[i]);
        painter.fillRect(ax, y, charWidth, lineHeight, regColors[i]);
      }

      if (isSelected[i]) {
        int hexW = 2 * charWidth;
        if (i + 1 < count && isSelected[i + 1])
          hexW += (i == 7 ? 2 : 1) * charWidth;
        painter.fillRect(hx, y, hexW, lineHeight, selBg);
        painter.fillRect(ax, y, charWidth, lineHeight, selBg);
      }
    }

    // ASCII column border pipes
    painter.setPen(pipeColor);
    painter.drawText(xOrigin + kAsciiPipeCol * charWidth, y + textBaseline,
                     QStringLiteral("|"));
    painter.drawText(xOrigin + (kAsciiStartCol + bytesPerLine) * charWidth,
                     y + textBaseline, QStringLiteral("|"));

    // Pass 2: Hex bytes and ASCII characters
    for (int i = 0; i < count; ++i) {
      const unsigned char b =
          static_cast<unsigned char>(bytes.at(lineOffset + i));
      const int hx = xOrigin + hexColumnForByte(i) * charWidth;
      const int ax = xOrigin + (kAsciiStartCol + i) * charWidth;

      QChar hexBuf[2] = {QLatin1Char(kHexDigits[b >> 4]),
                         QLatin1Char(kHexDigits[b & 0x0F])};
      painter.setPen(isSelected[i] ? selFg : textColor);
      painter.drawText(hx, y + textBaseline, QString(hexBuf, 2));

      const bool printable = (b >= 0x20 && b <= 0x7E);
      const QChar asciiChar = printable ? QLatin1Char(static_cast<char>(b))
                                        : QLatin1Char('.');
      painter.setPen(isSelected[i] ? selFg
                                   : (printable ? textColor : mutedColor));
      painter.drawText(ax, y + textBaseline, QString(asciiChar));
    }
  }

  // Footer note when the file exceeds maxDisplayBytes
  const int footerLine = dataLines + 1;
  if (truncated && footerLine >= firstLine &&
      footerLine < firstLine + visibleLines) {
    const int fy = kTopMargin + (footerLine - firstLine) * lineHeight;
    painter.setPen(mutedColor);
    const QString note =
        QStringLiteral("%1 (%2 / %3 %4)")
            .arg(lnk::trText("Display truncated to first 2 MiB"))
            .arg(displaySize)
            .arg(bytes.size())
            .arg(lnk::trText("bytes"));
    painter.drawText(xOrigin, fy + textBaseline, note);
  }
}

void HexView::resizeEvent(QResizeEvent *event) {
  QAbstractScrollArea::resizeEvent(event);
  updateScrollbars();
}

void HexView::mousePressEvent(QMouseEvent *event) {
  if (event->button() == Qt::LeftButton) {
    const qsizetype offset = byteAtPosition(event->position().toPoint());
    if (offset >= 0) {
      selectSpan({offset, 1}, false);
      emit byteClicked(offset);
    }
  }
  QAbstractScrollArea::mousePressEvent(event);
}
