#include "i18n.h"
#include "icons.h"
#include "lnk.h"
#include "mainwindow.h"
#include "urlshortcut.h"
#include <QApplication>
#include <QFile>
#include <QFileDialog>
#include <QLineEdit>
#include <QPushButton>
#include <QStatusBar>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>

int main(int argc, char **argv) {
  QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
  QApplication app(argc, argv);
  lnk::installLanguage(lnk::Language::English);
  QTemporaryDir dir;
  if (!dir.isValid())
    qFatal("Missing temporary directory");
  auto ico = dir.filePath("test.ico");
  QImage test(32, 32, QImage::Format_ARGB32);
  test.fill(Qt::red);
  if (!test.save(ico, "ICO") ||
      lnk::readIcon(ico, 0).pixelColor(1, 1) != QColor(Qt::red))
    qFatal("ICO preview failed");
  if (lnk::listIcons(ico).size() != 1 || lnk::readIconFrames(ico, 0).isEmpty())
    qFatal("ICO group/frame listing failed");
  for (int i = 1; i < argc; i++) {
    auto path = QString::fromLocal8Bit(argv[i]);
    auto image = lnk::readIcon(path, 0);
    qInfo() << "Read icon" << path << image.size();
    try {
      lnk::readIcon(path, INT_MIN);
      qFatal("Missing icon ID accepted");
    } catch (const std::invalid_argument &) {
    }
  }
  MainWindow window;
  window.show();
  auto tabs = window.findChild<QTabWidget *>();
  auto tree = window.findChild<QTreeWidget *>();
  if (!tabs || tabs->count() != 4)
    qFatal("Expected 4 tabs (Inspect, Generate, Batch, Diff)");
  tabs->setCurrentIndex(1);
  auto save = tabs->currentWidget()->findChild<QPushButton *>();
  if (!save || save->isEnabled())
    qFatal("Expected disabled Save button");
  auto path = dir.filePath("report.lnk");
  QString target = QStringLiteral("C:\\Docs\\报告.pdf");
  window.findChild<QLineEdit *>("targetPath")->setText(target);
  QTimer::singleShot(0, [&] {
    auto dialog = qobject_cast<QFileDialog *>(app.activeModalWidget());
    if (!dialog)
      qFatal("Missing save dialog");
    dialog->selectFile(path);
    static_cast<QDialog *>(dialog)->accept();
  });
  QTimer::singleShot(10000, [] { qFatal("Dialog timed out"); });
  save->click();
  // On Windows exists() can follow the .lnk to the intentionally absent PDF.
  QFile shortcut(path);
  if (!shortcut.open(QIODevice::ReadOnly))
    qFatal("Cannot open saved shortcut: %s", qPrintable(shortcut.errorString()));
  if (lnk::parse(shortcut.readAll()).link.target != target)
    qFatal("Incorrect target in saved shortcut");
  if (tabs->currentIndex() != 0 || !tree->currentItem() ||
      tree->currentItem()->text(1) != target)
    qFatal("Inspect failed: %s", qPrintable(window.statusBar()->currentMessage()));
  window.inspect(dir.filePath("missing.lnk"));
  if (tree->topLevelItemCount() != 0 ||
      window.statusBar()->currentMessage().isEmpty())
    qFatal("Stale results after failed open");

  // Inspect .url shortcut and exercise Batch + Diff tabs
  auto urlPath = dir.filePath("site.url");
  {
    QFile f(urlPath);
    if (!f.open(QIODevice::WriteOnly))
      qFatal("Cannot write .url fixture");
    auto ub = lnk::generateUrl({"https://example.com", {}, 0, {}, 0, {}, {}, {}, 0});
    if (f.write(ub) != ub.size())
      qFatal("Short .url write");
  }
  window.inspect(urlPath);
  if (tabs->currentIndex() != 0 || !tree->currentItem() ||
      tree->currentItem()->text(1) != "https://example.com")
    qFatal(".url inspect failed");

  window.openBatch({dir.path()});
  if (tabs->currentIndex() != 2)
    qFatal("Expected Batch tab after openBatch");
  tabs->setCurrentIndex(3);
  if (tabs->currentIndex() != 3)
    qFatal("Expected Diff tab");

  qInfo() << "Window tests passed";
}
