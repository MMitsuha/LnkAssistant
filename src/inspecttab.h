#pragma once

#include "jumplist.h"
#include "lnk.h"
#include "security.h"
#include <QWidget>

class HexView;
class QComboBox;
class QFrame;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QSplitter;
class QTabBar;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;

class InspectTab : public QWidget {
  Q_OBJECT
public:
  explicit InspectTab(QWidget *parent = nullptr);

  void inspectFile(const QString &path, bool openInNewTab = false);
  void inspectBytes(const QString &displayName, const QByteArray &data,
                    const QString &filePath = {});
  void retranslateUi();
  void refreshPathMapping();
  QTreeWidget *treeWidget() const { return tree; }
  void openIconBrowser();

signals:
  void statusMessage(const QString &message);
  void editInGenerateRequested(const lnk::Shortcut &shortcut);
  void fileOpened(const QString &path);

private:
  struct DocumentState {
    QString title;
    QString path;
    QByteArray rawBytes;
    bool loaded = false;
    bool isUrl = false;
    bool isJumpList = false;
    lnk::Report report;
    lnk::AuditReport audit;
    lnk::JumpListReport jumpList;
    int selectedJumpEntry = -1;
    QString statusText;
  };

  void addDocumentTab(const QString &title);
  void switchDocument(int index);
  void closeDocument(int index);
  void renderCurrentDocument();
  void renderReport(const lnk::Report &report, const lnk::AuditReport &audit,
                    const QByteArray &rawBytes, const QString &filePath);
  void updateRiskBanner(const lnk::AuditReport &audit);
  void updateLegacyBanner(const lnk::Report &report);
  void updateMappedPathBanner(const lnk::Report &report);
  void applyTreeFilter(const QString &filter);
  void onTreeItemSelected();
  void onHexByteClicked(qsizetype offset);
  void saveSanitizedCopy();
  void exportReport();
  void exportOverlay();
  void copyEffectiveCommand();

  QTabBar *docTabs = nullptr;
  QLineEdit *source = nullptr;
  QPushButton *browseBtn = nullptr;
  QLabel *encodingLabel = nullptr;
  QComboBox *encoding = nullptr;
  QLabel *limitLabel = nullptr;
  QComboBox *sizeLimit = nullptr;
  QLineEdit *filterEdit = nullptr;
  QToolButton *hexToggleBtn = nullptr;

  QFrame *summaryCard = nullptr;
  QLabel *riskBadge = nullptr;
  QLabel *riskDetails = nullptr;
  QLabel *cmdTitleLabel = nullptr;
  QLineEdit *cmdPreview = nullptr;
  QToolButton *copyCmdBtn = nullptr;
  QToolButton *editInGenBtn = nullptr;
  QToolButton *sanitizeBtn = nullptr;
  QToolButton *exportReportBtn = nullptr;
  QToolButton *exportOverlayBtn = nullptr;

  QFrame *legacyBanner = nullptr;
  QHBoxLayout *legacyLayout = nullptr;
  QLabel *legacyLabel = nullptr;

  QFrame *mappedBanner = nullptr;
  QLabel *mappedLabel = nullptr;
  QToolButton *revealMappedBtn = nullptr;
  QToolButton *previewMappedIconBtn = nullptr;
  QString currentMappedTarget;
  QString currentMappedIcon;

  QFrame *jumpListPanel = nullptr;
  QLabel *jumpListLabel = nullptr;
  QListWidget *jumpListWidget = nullptr;

  QSplitter *splitter = nullptr;
  QTreeWidget *tree = nullptr;
  HexView *hexView = nullptr;

  QPushButton *previewIconBtn = nullptr;
  QPushButton *copyValueBtn = nullptr;

  QList<DocumentState> docs;
  int currentDoc = -1;
  bool updatingSelection = false;
};
