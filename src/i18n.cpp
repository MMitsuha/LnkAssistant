#include "i18n.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QHash>
#include <QPointer>
#include <QSettings>
#include <QTranslator>
#include <cstring>

namespace lnk {
namespace {

const QHash<QByteArray, QString> &chineseDictionary() {
  static const QHash<QByteArray, QString> dict = {
      // Application
      {QByteArrayLiteral("Lnk Assistant"), QStringLiteral("Lnk Assistant")},

      // Main tabs
      {QByteArrayLiteral("Inspect"), QStringLiteral("查看")},
      {QByteArrayLiteral("Generate"), QStringLiteral("创建")},
      {QByteArrayLiteral("Batch"), QStringLiteral("批量")},
      {QByteArrayLiteral("Diff"), QStringLiteral("对比")},

      // Menus & global actions
      {QByteArrayLiteral("File"), QStringLiteral("文件")},
      {QByteArrayLiteral("Tools"), QStringLiteral("工具")},
      {QByteArrayLiteral("Language"), QStringLiteral("语言")},
      {QByteArrayLiteral("Help"), QStringLiteral("帮助")},
      {QByteArrayLiteral("Open…"), QStringLiteral("打开…")},
      {QByteArrayLiteral("Open..."), QStringLiteral("打开…")},
      {QByteArrayLiteral("Recent Files"), QStringLiteral("最近打开")},
      {QByteArrayLiteral("Clear Recent"), QStringLiteral("清空最近记录")},
      {QByteArrayLiteral("Path Mappings…"), QStringLiteral("路径映射…")},
      {QByteArrayLiteral("Path Mappings..."), QStringLiteral("路径映射…")},
      {QByteArrayLiteral("Preview Local Icon…"), QStringLiteral("预览本地图标…")},
      {QByteArrayLiteral("Preview Local Icon..."), QStringLiteral("预览本地图标…")},
      {QByteArrayLiteral("English"), QStringLiteral("English")},
      {QByteArrayLiteral("简体中文"), QStringLiteral("简体中文")},
      {QByteArrayLiteral("About Lnk Assistant"), QStringLiteral("关于 Lnk Assistant")},
      {QByteArrayLiteral("Quit"), QStringLiteral("退出")},

      // Inspect UI
      {QByteArrayLiteral("Legacy encoding"), QStringLiteral("旧版编码")},
      {QByteArrayLiteral("Read limit"), QStringLiteral("读取上限")},
      {QByteArrayLiteral("Filter fields…"), QStringLiteral("筛选字段…")},
      {QByteArrayLiteral("Filter fields..."), QStringLiteral("筛选字段…")},
      {QByteArrayLiteral("Copy value"), QStringLiteral("复制值")},
      {QByteArrayLiteral("Copy command"), QStringLiteral("复制命令")},
      {QByteArrayLiteral("Edit in Generate"), QStringLiteral("在“创建”中编辑")},
      {QByteArrayLiteral("Save sanitized…"), QStringLiteral("另存为净化副本…")},
      {QByteArrayLiteral("Save sanitized..."), QStringLiteral("另存为净化副本…")},
      {QByteArrayLiteral("Export report…"), QStringLiteral("导出报告…")},
      {QByteArrayLiteral("Export report..."), QStringLiteral("导出报告…")},
      {QByteArrayLiteral("Export overlay…"), QStringLiteral("导出附加数据…")},
      {QByteArrayLiteral("Export overlay..."), QStringLiteral("导出附加数据…")},
      {QByteArrayLiteral("Hex view"), QStringLiteral("十六进制视图")},
      {QByteArrayLiteral("Preview local icon…"), QStringLiteral("预览本地图标…")},
      {QByteArrayLiteral("Preview local icon..."), QStringLiteral("预览本地图标…")},
      {QByteArrayLiteral("Reveal mapped target"), QStringLiteral("定位映射目标")},
      {QByteArrayLiteral("Preview mapped icon"), QStringLiteral("预览映射图标")},
      {QByteArrayLiteral("Jump List entries"), QStringLiteral("跳转列表条目")},
      {QByteArrayLiteral("Effective command"), QStringLiteral("实际执行命令")},
      {QByteArrayLiteral("Target"), QStringLiteral("目标")},
      {QByteArrayLiteral("Risk"), QStringLiteral("风险")},
      {QByteArrayLiteral("Clean"), QStringLiteral("安全")},
      {QByteArrayLiteral("Low"), QStringLiteral("低")},
      {QByteArrayLiteral("Medium"), QStringLiteral("中")},
      {QByteArrayLiteral("High"), QStringLiteral("高")},
      {QByteArrayLiteral("Critical"), QStringLiteral("严重")},
      {QByteArrayLiteral("Legacy encoding candidates:"),
       QStringLiteral("候选旧版编码：")},
      {QByteArrayLiteral("Use"), QStringLiteral("应用")},
      {QByteArrayLiteral("Close tab"), QStringLiteral("关闭标签页")},
      {QByteArrayLiteral(
           "Drop a shortcut, .url or Jump List here, or enter a path and press Return"),
       QStringLiteral(
           "将快捷方式、.url 或跳转列表拖放到此处，或输入路径后按回车")},
      {QByteArrayLiteral(
           "Drop a shortcut here or enter a path and press Return"),
       QStringLiteral("将快捷方式拖放到此处，或输入路径后按回车")},
      {QByteArrayLiteral("Value"), QStringLiteral("值")},
      {QByteArrayLiteral("Unresolved"), QStringLiteral("未解析")},
      {QByteArrayLiteral("Open shortcut"), QStringLiteral("打开快捷方式")},
      {QByteArrayLiteral("File exceeds the selected read limit."),
       QStringLiteral("文件超过所选的读取上限。")},
      {QByteArrayLiteral("Security findings"), QStringLiteral("安全审计发现")},
      {QByteArrayLiteral("Security Audit"), QStringLiteral("安全审计")},
      {QByteArrayLiteral("No security findings"), QStringLiteral("未发现安全风险")},
      {QByteArrayLiteral("Overlay"), QStringLiteral("附加数据")},
      {QByteArrayLiteral("Western (1252)"), QStringLiteral("西欧 (1252)")},
      {QByteArrayLiteral("GBK (936)"), QStringLiteral("简体中文 GBK (936)")},
      {QByteArrayLiteral("Big5 (950)"), QStringLiteral("繁体中文 Big5 (950)")},
      {QByteArrayLiteral("Japanese (932)"), QStringLiteral("日语 Shift-JIS (932)")},
      {QByteArrayLiteral("Korean (949)"), QStringLiteral("韩语 (949)")},
      {QByteArrayLiteral("Cyrillic (1251)"), QStringLiteral("西里尔语 (1251)")},
      {QByteArrayLiteral("UTF-8"), QStringLiteral("UTF-8")},
      {QByteArrayLiteral("Latin-1"), QStringLiteral("Latin-1")},

      // Generate UI
      {QByteArrayLiteral("Format"), QStringLiteral("格式")},
      {QByteArrayLiteral("Preset"), QStringLiteral("预设")},
      {QByteArrayLiteral("Custom"), QStringLiteral("自定义")},
      {QByteArrayLiteral("PowerShell Script Runner"),
       QStringLiteral("PowerShell 脚本运行器")},
      {QByteArrayLiteral("Admin Terminal"), QStringLiteral("管理员终端")},
      {QByteArrayLiteral("Portable Relative App"),
       QStringLiteral("便携相对路径应用")},
      {QByteArrayLiteral("Network Share Folder"), QStringLiteral("网络共享文件夹")},
      {QByteArrayLiteral("Browser Profile"), QStringLiteral("浏览器配置文件")},
      {QByteArrayLiteral("Target is a folder"), QStringLiteral("目标为文件夹")},
      {QByteArrayLiteral("Run as administrator"), QStringLiteral("以管理员身份运行")},
      {QByteArrayLiteral("Description"), QStringLiteral("描述")},
      {QByteArrayLiteral("Working directory"), QStringLiteral("工作目录")},
      {QByteArrayLiteral("Arguments"), QStringLiteral("参数")},
      {QByteArrayLiteral("Icon location"), QStringLiteral("图标位置")},
      {QByteArrayLiteral("Browse icon…"), QStringLiteral("浏览图标…")},
      {QByteArrayLiteral("Browse icon..."), QStringLiteral("浏览图标…")},
      {QByteArrayLiteral("Icon index"), QStringLiteral("图标索引")},
      {QByteArrayLiteral("Window"), QStringLiteral("窗口模式")},
      {QByteArrayLiteral("Normal"), QStringLiteral("常规")},
      {QByteArrayLiteral("Maximized"), QStringLiteral("最大化")},
      {QByteArrayLiteral("Minimized"), QStringLiteral("最小化")},
      {QByteArrayLiteral("Hotkey"), QStringLiteral("快捷键")},
      {QByteArrayLiteral("None"), QStringLiteral("无")},
      {QByteArrayLiteral("Live command preview"), QStringLiteral("实时命令预览")},
      {QByteArrayLiteral("Save shortcut…"), QStringLiteral("保存快捷方式…")},
      {QByteArrayLiteral("Save shortcut..."), QStringLiteral("保存快捷方式…")},
      {QByteArrayLiteral("URL"), QStringLiteral("网址 (URL)")},
      {QByteArrayLiteral(
           "Create a Windows shortcut (.lnk) or Internet shortcut (.url)."),
       QStringLiteral("创建 Windows 快捷方式（.lnk）或网络快捷方式（.url）。")},
      {QByteArrayLiteral(
           "Create a Windows shortcut. Only the target is required."),
       QStringLiteral("创建 Windows 快捷方式。仅目标为必填项。")},
      {QByteArrayLiteral("Windows Shortcut (.lnk)"),
       QStringLiteral("Windows 快捷方式 (.lnk)")},
      {QByteArrayLiteral("Internet Shortcut (.url)"),
       QStringLiteral("网络快捷方式 (.url)")},
      {QByteArrayLiteral("Cannot create shortcut"),
       QStringLiteral("无法创建快捷方式")},
      {QByteArrayLiteral("Save shortcut"), QStringLiteral("保存快捷方式")},
      {QByteArrayLiteral("Save failed"), QStringLiteral("保存失败")},
      {QByteArrayLiteral("File name"), QStringLiteral("文件名")},
      {QByteArrayLiteral("Use the .lnk extension."),
       QStringLiteral("请使用 .lnk 扩展名。")},
      {QByteArrayLiteral("Use the .url extension."),
       QStringLiteral("请使用 .url 扩展名。")},

      // Batch UI
      {QByteArrayLiteral("Scan folder…"), QStringLiteral("扫描文件夹…")},
      {QByteArrayLiteral("Scan folder..."), QStringLiteral("扫描文件夹…")},
      {QByteArrayLiteral("Add files…"), QStringLiteral("添加文件…")},
      {QByteArrayLiteral("Add files..."), QStringLiteral("添加文件…")},
      {QByteArrayLiteral("Clear"), QStringLiteral("清空")},
      {QByteArrayLiteral("Filter…"), QStringLiteral("筛选…")},
      {QByteArrayLiteral("Filter..."), QStringLiteral("筛选…")},
      {QByteArrayLiteral("Recursive"), QStringLiteral("递归子目录")},
      {QByteArrayLiteral("Export JSON…"), QStringLiteral("导出 JSON…")},
      {QByteArrayLiteral("Export JSON..."), QStringLiteral("导出 JSON…")},
      {QByteArrayLiteral("Export CSV…"), QStringLiteral("导出 CSV…")},
      {QByteArrayLiteral("Export CSV..."), QStringLiteral("导出 CSV…")},
      {QByteArrayLiteral("Export Markdown…"), QStringLiteral("导出 Markdown…")},
      {QByteArrayLiteral("Export Markdown..."), QStringLiteral("导出 Markdown…")},
      {QByteArrayLiteral("Batch path migration"), QStringLiteral("批量路径迁移")},
      {QByteArrayLiteral("Find prefix"), QStringLiteral("查找前缀")},
      {QByteArrayLiteral("Replace with"), QStringLiteral("替换为")},
      {QByteArrayLiteral("Preview changes"), QStringLiteral("预览更改")},
      {QByteArrayLiteral("Apply migration…"), QStringLiteral("应用迁移…")},
      {QByteArrayLiteral("Apply migration..."), QStringLiteral("应用迁移…")},
      {QByteArrayLiteral("Kind"), QStringLiteral("类型")},
      {QByteArrayLiteral("Machine ID"), QStringLiteral("主机名 (Machine ID)")},
      {QByteArrayLiteral("Modified"), QStringLiteral("修改时间")},
      {QByteArrayLiteral("Case sensitive"), QStringLiteral("区分大小写")},
      {QByteArrayLiteral("Findings"), QStringLiteral("发现数")},
      {QByteArrayLiteral("Error"), QStringLiteral("错误")},
      {QByteArrayLiteral("Open in Inspect"), QStringLiteral("在“查看”中打开")},

      // Diff UI
      {QByteArrayLiteral("Left file"), QStringLiteral("左侧文件")},
      {QByteArrayLiteral("Right file"), QStringLiteral("右侧文件")},
      {QByteArrayLiteral("Compare"), QStringLiteral("对比")},
      {QByteArrayLiteral("Show differences only"), QStringLiteral("仅显示差异")},
      {QByteArrayLiteral("Export Diff…"), QStringLiteral("导出差异…")},
      {QByteArrayLiteral("Export Diff..."), QStringLiteral("导出差异…")},
      {QByteArrayLiteral("Section"), QStringLiteral("分组")},
      {QByteArrayLiteral("Field"), QStringLiteral("字段")},
      {QByteArrayLiteral("Left"), QStringLiteral("左侧")},
      {QByteArrayLiteral("Right"), QStringLiteral("右侧")},
      {QByteArrayLiteral("Status"), QStringLiteral("状态")},
      {QByteArrayLiteral("Browse…"), QStringLiteral("浏览…")},
      {QByteArrayLiteral("Browse..."), QStringLiteral("浏览…")},
      {QByteArrayLiteral("Swap"), QStringLiteral("交换")},
      {QByteArrayLiteral("Unchanged"), QStringLiteral("未变化")},
      {QByteArrayLiteral("Added"), QStringLiteral("新增")},
      {QByteArrayLiteral("Removed"), QStringLiteral("移除")},
      {QByteArrayLiteral("Changed"), QStringLiteral("已更改")},

      // Icon browser dialog
      {QByteArrayLiteral("Icon browser"), QStringLiteral("图标浏览器")},
      {QByteArrayLiteral("Icon preview"), QStringLiteral("图标预览")},
      {QByteArrayLiteral("Group index or negative ID"),
       QStringLiteral("图标组索引或负资源 ID")},
      {QByteArrayLiteral("Available frames"), QStringLiteral("可用分辨率帧")},
      {QByteArrayLiteral("Export PNG…"), QStringLiteral("导出 PNG…")},
      {QByteArrayLiteral("Export PNG..."), QStringLiteral("导出 PNG…")},
      {QByteArrayLiteral("Use in Generate"), QStringLiteral("用于“创建”")},
      {QByteArrayLiteral("Icon groups"), QStringLiteral("图标组")},
      {QByteArrayLiteral("Choose a local icon source"),
       QStringLiteral("选择本地图标源")},
      {QByteArrayLiteral("Export icon"), QStringLiteral("导出图标")},
      {QByteArrayLiteral("Export failed"), QStringLiteral("导出失败")},

      // Path mapping dialog
      {QByteArrayLiteral("Cross-platform path mappings"),
       QStringLiteral("跨平台路径映射")},
      {QByteArrayLiteral("Windows prefix"), QStringLiteral("Windows 路径前缀")},
      {QByteArrayLiteral("Local prefix"), QStringLiteral("本地路径前缀")},
      {QByteArrayLiteral("Add rule"), QStringLiteral("添加规则")},
      {QByteArrayLiteral("Remove selected"), QStringLiteral("删除选中项")},
      {QByteArrayLiteral("Save"), QStringLiteral("保存")},
      {QByteArrayLiteral("Cancel"), QStringLiteral("取消")},
      {QByteArrayLiteral("Close"), QStringLiteral("关闭")},
      {QByteArrayLiteral("OK"), QStringLiteral("确定")},

      // About / common descriptions
      {QByteArrayLiteral(
           "Inspect and create Windows Shell Links (.lnk). Targets are never launched."),
       QStringLiteral(
           "查看和创建 Windows 快捷方式（.lnk）。目标程序绝不会被启动。")},
      {QByteArrayLiteral(
           "Inspect, audit, diff, batch-migrate, and create Windows shortcuts (.lnk, .url) and Jump Lists. Targets are never launched."),
       QStringLiteral(
           "查看、审计、对比、批量迁移并创建 Windows 快捷方式（.lnk、.url）和跳转列表。目标程序绝不会被启动。")},
  };
  return dict;
}

QString lookupChinese(const char *sourceText) {
  if (!sourceText || !*sourceText)
    return {};
  const auto key = QByteArray::fromRawData(
      sourceText, static_cast<qsizetype>(std::strlen(sourceText)));
  const auto &dict = chineseDictionary();
  if (auto it = dict.constFind(key); it != dict.constEnd())
    return it.value();
  return {};
}

class BuiltInChineseTranslator final : public QTranslator {
public:
  using QTranslator::QTranslator;

  bool isEmpty() const override { return chineseDictionary().isEmpty(); }

  QString translate(const char *context, const char *sourceText,
                    const char *disambiguation = nullptr,
                    int n = -1) const override {
    Q_UNUSED(context);
    Q_UNUSED(disambiguation);
    Q_UNUSED(n);
    return lookupChinese(sourceText);
  }
};

Language g_currentLanguage = Language::English;
QPointer<QTranslator> g_activeTranslator;

constexpr auto kOrgName = "MMitsuha";
constexpr auto kAppName = "LnkAssistant";
constexpr auto kLanguageKey = "ui/language";

} // namespace

void installLanguage(Language lang) {
  g_currentLanguage = lang;
  auto *app = QCoreApplication::instance();
  if (!app)
    return;

  if (QTranslator *old = g_activeTranslator.data()) {
    QCoreApplication::removeTranslator(old);
    g_activeTranslator.clear();
    delete old;
  }

  if (lang == Language::Chinese) {
    auto *translator = new BuiltInChineseTranslator(app);
    g_activeTranslator = translator;
    QCoreApplication::installTranslator(translator);
  }
}

Language currentLanguage() { return g_currentLanguage; }

Language loadSavedLanguage() {
  QSettings settings(QString::fromLatin1(kOrgName),
                     QString::fromLatin1(kAppName));
  const QString value =
      settings.value(QString::fromLatin1(kLanguageKey), QStringLiteral("en"))
          .toString()
          .trimmed();
  if (value.compare(QStringLiteral("zh-CN"), Qt::CaseInsensitive) == 0 ||
      value.compare(QStringLiteral("zh_CN"), Qt::CaseInsensitive) == 0 ||
      value.startsWith(QStringLiteral("zh"), Qt::CaseInsensitive)) {
    return Language::Chinese;
  }
  return Language::English;
}

void saveLanguage(Language lang) {
  QSettings settings(QString::fromLatin1(kOrgName),
                     QString::fromLatin1(kAppName));
  settings.setValue(QString::fromLatin1(kLanguageKey),
                    lang == Language::Chinese ? QStringLiteral("zh-CN")
                                              : QStringLiteral("en"));
}

QString trText(const char *english) {
  if (!english)
    return {};
  if (g_currentLanguage == Language::Chinese) {
    if (QString translated = lookupChinese(english); !translated.isEmpty())
      return translated;
  }
  return QString::fromUtf8(english);
}

} // namespace lnk
