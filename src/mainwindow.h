#pragma once

#include <QMainWindow>
#include <QStringList>

class BatchTab;
class DiffTab;
class GenerateTab;
class InspectTab;
class QAction;
class QMenu;
class QTabWidget;

class MainWindow : public QMainWindow {
  Q_OBJECT
public:
  MainWindow();
  void inspect(QString path);
  void openBatch(const QStringList &paths);

protected:
  void dragEnterEvent(QDragEnterEvent *event) override;
  void dropEvent(QDropEvent *event) override;

private:
  void setupMenus();
  void openFileDialog();
  void openIconPreview();
  void openPathMappings();
  void addRecentFile(const QString &path);
  void rebuildRecentMenu();
  void clearRecentFiles();
  void switchLanguage(bool chinese);
  void retranslateUi();

  QTabWidget *tabs = nullptr;
  InspectTab *inspectTab = nullptr;
  GenerateTab *generateTab = nullptr;
  BatchTab *batchTab = nullptr;
  DiffTab *diffTab = nullptr;

  QMenu *fileMenu = nullptr;
  QAction *openAction = nullptr;
  QMenu *recentMenu = nullptr;
  QAction *quitAction = nullptr;

  QMenu *toolsMenu = nullptr;
  QAction *iconPreviewAction = nullptr;
  QAction *pathMapAction = nullptr;

  QMenu *langMenu = nullptr;
  QAction *englishAction = nullptr;
  QAction *chineseAction = nullptr;

  QMenu *helpMenu = nullptr;
  QAction *aboutAction = nullptr;
};
