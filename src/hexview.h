#pragma once

#include "lnk.h"
#include <QAbstractScrollArea>
#include <QColor>
#include <QList>

struct HexRegion {
  lnk::ByteSpan span;
  QColor color;
  QString label;
};

class HexView : public QAbstractScrollArea {
  Q_OBJECT
public:
  explicit HexView(QWidget *parent = nullptr);

  void setData(const QByteArray &data, const QList<HexRegion> &regions = {});
  void clear();
  void selectSpan(lnk::ByteSpan span, bool scrollTo = true);
  lnk::ByteSpan selectedSpan() const { return selection; }

signals:
  void byteClicked(qsizetype offset);

protected:
  void paintEvent(QPaintEvent *event) override;
  void resizeEvent(QResizeEvent *event) override;
  void mousePressEvent(QMouseEvent *event) override;

private:
  void updateScrollbars();
  qsizetype byteAtPosition(const QPoint &pos) const;
  QColor regionColorAt(qsizetype offset) const;

  QByteArray bytes;
  QList<HexRegion> regions;
  lnk::ByteSpan selection;
  int charWidth = 8;
  int lineHeight = 18;
  static constexpr int bytesPerLine = 16;
  static constexpr qsizetype maxDisplayBytes = 2 * 1024 * 1024;
};
