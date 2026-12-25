#include "i18n.h"
#include "mainwindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QFileInfo>

int main(int argc, char *argv[]) {
  QApplication app(argc, argv);
  QCoreApplication::setOrganizationName(QStringLiteral("MMitsuha"));
  QCoreApplication::setApplicationName(QStringLiteral("LnkAssistant"));
  lnk::installLanguage(lnk::loadSavedLanguage());

  MainWindow w;
  w.show();

  const QStringList args = app.arguments().mid(1);
  if (args.size() == 1) {
    const QFileInfo info(args.first());
    if (info.isDir())
      w.openBatch(args);
    else
      w.inspect(args.first());
  } else if (args.size() > 1) {
    w.openBatch(args);
  }

  return app.exec();
}
