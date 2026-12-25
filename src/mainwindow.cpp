#include "mainwindow.h"
#include "batchtab.h"
#include "difftab.h"
#include "generatetab.h"
#include "i18n.h"
#include "icondialog.h"
#include "inspecttab.h"
#include "pathmap.h"
#include "pathmapdialog.h"

#include <QAction>
#include <QActionGroup>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QKeySequence>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QSettings>
#include <QStatusBar>
#include <QTabWidget>
#include <QUrl>

namespace {

constexpr int kTabInspect = 0;
constexpr int kTabGenerate = 1;
constexpr int kTabBatch = 2;
constexpr int kTabDiff = 3;
constexpr int kMaxRecentFiles = 10;

QStringList extractLocalPaths(const QMimeData *mime) {
  QStringList paths;
  if (!mime || !mime->hasUrls())
    return paths;
  for (const auto &url : mime->urls()) {
    if (url.isLocalFile()) {
      const QString local = url.toLocalFile();
      if (!local.isEmpty())
        paths.append(local);
    }
  }
  return paths;
}

bool isShortcutFile(const QString &path) {
  const QFileInfo info(path);
  return info.isFile() && (path.endsWith(".lnk", Qt::CaseInsensitive) ||
                           path.endsWith(".url", Qt::CaseInsensitive));
}

QString escapeMenuText(QString text) {
  return text.replace(QLatin1Char('&'), QStringLiteral("&&"));
}

} // namespace

MainWindow::MainWindow() {
  resize(1040, 720);
  setAcceptDrops(true);

  tabs = new QTabWidget(this);
  setCentralWidget(tabs);

  inspectTab = new InspectTab(this);
  generateTab = new GenerateTab(this);
  batchTab = new BatchTab(this);
  diffTab = new DiffTab(this);

  // Exact tab order required for WindowTests and UX:
  // 0: Inspect, 1: Generate, 2: Batch, 3: Diff
  tabs->addTab(inspectTab, lnk::trText("Inspect"));
  tabs->addTab(generateTab, lnk::trText("Generate"));
  tabs->addTab(batchTab, lnk::trText("Batch"));
  tabs->addTab(diffTab, lnk::trText("Diff"));

  connect(generateTab, &GenerateTab::savedShortcut, this,
          [this](const QString &path) { inspect(path); });

  connect(inspectTab, &InspectTab::editInGenerateRequested, this,
          [this](const lnk::Shortcut &shortcut) {
            generateTab->loadShortcut(shortcut);
            tabs->setCurrentIndex(kTabGenerate);
          });

  connect(inspectTab, &InspectTab::fileOpened, this,
          &MainWindow::addRecentFile);

  connect(batchTab, &BatchTab::openFileRequested, this,
          [this](const QString &path) { inspect(path); });

  connect(inspectTab, &InspectTab::statusMessage, this,
          [this](const QString &msg) { statusBar()->showMessage(msg); });
  connect(batchTab, &BatchTab::statusMessage, this,
          [this](const QString &msg) { statusBar()->showMessage(msg); });
  connect(diffTab, &DiffTab::statusMessage, this,
          [this](const QString &msg) { statusBar()->showMessage(msg); });

  connect(tabs, &QTabWidget::currentChanged, this,
          [this] { statusBar()->clearMessage(); });

  setupMenus();
  retranslateUi();
}

void MainWindow::inspect(QString path) {
  tabs->setCurrentIndex(kTabInspect);
  inspectTab->inspectFile(path, false);
}

void MainWindow::openBatch(const QStringList &paths) {
  if (paths.isEmpty())
    return;
  tabs->setCurrentIndex(kTabBatch);
  batchTab->scanPaths(paths);
}

void MainWindow::dragEnterEvent(QDragEnterEvent *event) {
  if (!extractLocalPaths(event->mimeData()).isEmpty())
    event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent *event) {
  const QStringList paths = extractLocalPaths(event->mimeData());
  if (paths.isEmpty())
    return;

  if (tabs->currentIndex() == kTabDiff && paths.size() == 2 &&
      isShortcutFile(paths.at(0)) && isShortcutFile(paths.at(1))) {
    diffTab->compareFiles(paths.at(0), paths.at(1));
  } else if (paths.size() == 1 && !QFileInfo(paths.first()).isDir()) {
    inspect(paths.first());
  } else {
    openBatch(paths);
  }

  event->acceptProposedAction();
}

void MainWindow::setupMenus() {
  // File menu
  fileMenu = menuBar()->addMenu(QString());
  openAction = fileMenu->addAction(QString(), this, &MainWindow::openFileDialog);
  openAction->setShortcut(QKeySequence::Open);

  recentMenu = fileMenu->addMenu(QString());
  fileMenu->addSeparator();
  quitAction = fileMenu->addAction(QString(), this, &QWidget::close);
  quitAction->setShortcut(QKeySequence::Quit);

  // Tools menu
  toolsMenu = menuBar()->addMenu(QString());
  iconPreviewAction =
      toolsMenu->addAction(QString(), this, &MainWindow::openIconPreview);
  pathMapAction =
      toolsMenu->addAction(QString(), this, &MainWindow::openPathMappings);

  // Language menu
  langMenu = menuBar()->addMenu(QString());
  auto *langGroup = new QActionGroup(this);
  langGroup->setExclusive(true);

  englishAction = langMenu->addAction(QStringLiteral("English"));
  englishAction->setCheckable(true);
  langGroup->addAction(englishAction);

  chineseAction = langMenu->addAction(QStringLiteral("简体中文"));
  chineseAction->setCheckable(true);
  langGroup->addAction(chineseAction);

  if (lnk::currentLanguage() == lnk::Language::Chinese)
    chineseAction->setChecked(true);
  else
    englishAction->setChecked(true);

  connect(englishAction, &QAction::triggered, this,
          [this] { switchLanguage(false); });
  connect(chineseAction, &QAction::triggered, this,
          [this] { switchLanguage(true); });

  // Help menu
  helpMenu = menuBar()->addMenu(QString());
  aboutAction = helpMenu->addAction(QString(), this, [this] {
    QMessageBox::about(
        this, lnk::trText("Lnk Assistant"),
        lnk::trText(
            "Inspect, audit, diff, batch-migrate, and create Windows shortcuts "
            "(.lnk, .url) and Jump Lists. Targets are never launched."));
  });

  rebuildRecentMenu();
}

void MainWindow::openFileDialog() {
  const QString path = QFileDialog::getOpenFileName(
      this, lnk::trText("Open shortcut"), {},
      lnk::trText("Shortcuts (*.lnk *.LNK *.url *.URL "
                  "*.automaticDestinations-ms *.customDestinations-ms);;"
                  "All files (*)"),
      nullptr, QFileDialog::DontResolveSymlinks);
  if (!path.isEmpty())
    inspect(path);
}

void MainWindow::openIconPreview() {
  const QString path = QFileDialog::getOpenFileName(
      this, lnk::trText("Choose a local icon source"), {},
      lnk::trText("Icon sources (*.ico *.exe *.dll *.ICO *.EXE *.DLL);;"
                  "All files (*)"),
      nullptr, QFileDialog::DontResolveSymlinks);
  if (path.isEmpty())
    return;

  IconBrowserDialog dialog(path, 0, true, this);
  if (dialog.exec() == QDialog::Accepted && dialog.useInGenerateRequested()) {
    generateTab->setIconSelection(dialog.selectedFile(),
                                  dialog.selectedIndex());
    tabs->setCurrentIndex(kTabGenerate);
  }
}

void MainWindow::openPathMappings() {
  PathMapDialog dialog(this);
  if (dialog.exec() == QDialog::Accepted) {
    lnk::savePathRules(dialog.rules());
    inspectTab->refreshPathMapping();
  }
}

void MainWindow::addRecentFile(const QString &path) {
  if (path.isEmpty())
    return;

  QSettings settings(QStringLiteral("MMitsuha"),
                     QStringLiteral("LnkAssistant"));
  QStringList recent = settings.value(QStringLiteral("recentFiles")).toStringList();
  recent.removeAll(path);
  recent.prepend(path);
  while (recent.size() > kMaxRecentFiles)
    recent.removeLast();
  settings.setValue(QStringLiteral("recentFiles"), recent);
  rebuildRecentMenu();
}

void MainWindow::rebuildRecentMenu() {
  if (!recentMenu)
    return;

  recentMenu->clear();
  QSettings settings(QStringLiteral("MMitsuha"),
                     QStringLiteral("LnkAssistant"));
  const QStringList recent =
      settings.value(QStringLiteral("recentFiles")).toStringList();

  if (recent.isEmpty()) {
    auto *emptyAct = recentMenu->addAction(lnk::trText("No recent files"));
    emptyAct->setEnabled(false);
  } else {
    for (const auto &path : recent) {
      const QFileInfo info(path);
      const QString label =
          info.fileName().isEmpty()
              ? path
              : QString("%1  —  %2").arg(info.fileName(), info.path());
      auto *act = recentMenu->addAction(escapeMenuText(label), this,
                                        [this, path] { inspect(path); });
      act->setToolTip(path);
      act->setStatusTip(path);
    }
  }

  recentMenu->addSeparator();
  auto *clearAct = recentMenu->addAction(lnk::trText("Clear Recent"), this,
                                         &MainWindow::clearRecentFiles);
  clearAct->setEnabled(!recent.isEmpty());
}

void MainWindow::clearRecentFiles() {
  QSettings settings(QStringLiteral("MMitsuha"),
                     QStringLiteral("LnkAssistant"));
  settings.remove(QStringLiteral("recentFiles"));
  rebuildRecentMenu();
}

void MainWindow::switchLanguage(bool chinese) {
  const auto lang = chinese ? lnk::Language::Chinese : lnk::Language::English;
  lnk::installLanguage(lang);
  lnk::saveLanguage(lang);
  retranslateUi();
}

void MainWindow::retranslateUi() {
  setWindowTitle(lnk::trText("Lnk Assistant"));

  tabs->setTabText(kTabInspect, lnk::trText("Inspect"));
  tabs->setTabText(kTabGenerate, lnk::trText("Generate"));
  tabs->setTabText(kTabBatch, lnk::trText("Batch"));
  tabs->setTabText(kTabDiff, lnk::trText("Diff"));

  fileMenu->setTitle(lnk::trText("File"));
  openAction->setText(lnk::trText("Open…"));
  recentMenu->setTitle(lnk::trText("Recent Files"));
  quitAction->setText(lnk::trText("Quit"));

  toolsMenu->setTitle(lnk::trText("Tools"));
  iconPreviewAction->setText(lnk::trText("Preview Local Icon…"));
  pathMapAction->setText(lnk::trText("Path Mappings…"));

  langMenu->setTitle(lnk::trText("Language"));
  helpMenu->setTitle(lnk::trText("Help"));
  aboutAction->setText(lnk::trText("About Lnk Assistant"));

  rebuildRecentMenu();

  inspectTab->retranslateUi();
  generateTab->retranslateUi();
  batchTab->retranslateUi();
  diffTab->retranslateUi();
}
