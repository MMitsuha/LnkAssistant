#include "mainwindow.h"
#include <QApplication>

int main(int argc, char *argv[]) {
  QApplication a(argc, argv);
  MainWindow w;
  w.show();
  if (a.arguments().size() == 2)
    w.inspect(a.arguments().at(1));
  return a.exec();
}
