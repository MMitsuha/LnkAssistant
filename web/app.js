// LnkAssistant Web — Client-side UI controller (zero dependencies, zero uploads)
import {
  LEGACY_ENCODINGS,
  initWasm,
  getEngineInfo,
  parseShortcut,
  generateLnk,
  generateUrl,
  sanitizeLnk,
  diffReports,
  exportJson,
  exportMarkdown,
  createDemoSample,
  effectiveCommand,
  formatHotKey,
  hasEnvVar,
} from './lnk_parser.js';

const HEX_PAGE_SIZE = 4096;

// ==================== Internationalization (EN / 中文) ====================
const I18N = {
  en: {
    privacyBadge: '100% Local · Zero Upload',
    brandSubtitle: 'MS-SHLLINK (.lnk) & .url Forensic Inspector, Auditor & Generator',
    tabInspect: 'Inspect',
    tabGenerate: 'Generate',
    tabDiff: 'Diff',
    dropTitle: 'Drop a .lnk or .url file here to inspect safely',
    dropSubtitle: 'Parsed strictly in your browser — targets are never executed and files never leave your device.',
    openFile: 'Open File…',
    demoLabel: 'Demo Sample',
    demoCve2025: 'Suspicious CVE-2025-9491 + Overlay (.lnk)',
    demoBenign: 'Benign Notepad Shortcut (.lnk)',
    demoForensic: 'Forensic %ENV% + Tracker UUIDv1 (.lnk)',
    demoUrl: 'Risky Internet Shortcut (.url)',
    loadDemo: 'Load Demo Sample',
    encodingLabel: 'Legacy Encoding (ANSI)',
    emptyFeat1Title: 'Static Risk Audit',
    emptyFeat1Desc: 'Detects CVE-2025-9491 whitespace padding, LOLBins, Base64 obfuscation, NTLM icon leaks, target mismatches, and appended overlays.',
    emptyFeat2Title: 'Deep Forensics',
    emptyFeat2Desc: 'Decodes TrackerDataBlock UUIDv1 MAC addresses, UTC timestamps, clock sequences, Shell Item 0xbeef0004 MFT references, and DOS timestamps.',
    emptyFeat3Title: 'Interactive Hex Byte-Map',
    emptyFeat3Desc: 'Color-coded MS-SHLLINK byte layout synchronized two-way with every parsed field — click any field or any byte to inspect its exact span.',
    copy: 'Copy',
    copied: 'Copied to clipboard',
    copyFailed: 'Clipboard copy failed',
    editInGenerate: 'Edit in Generate',
    saveSanitized: 'Save Sanitized .lnk',
    exportJson: 'Export JSON',
    exportMd: 'Export Markdown',
    extractOverlay: 'Extract Trailing Overlay',
    effectiveCommand: 'Effective Command',
    revealWhitespace: 'Reveal hidden whitespace',
    parsedSections: 'Parsed Structure',
    filterFieldsPlaceholder: 'Filter fields…',
    expandAll: 'Expand',
    collapseAll: 'Collapse',
    hexByteMap: 'Interactive Hex Byte-Map',
    hexHint: 'Click any field or byte to cross-highlight',
    genTitle: 'Create Windows Shortcut',
    genSubtitle: 'Generate clean Unicode .lnk or .url files entirely offline.',
    presetsLabel: 'Quick Presets',
    fieldTarget: 'Target Path',
    fieldUrl: 'Target URL',
    targetHelp: 'Unquoted Drive (C:\\…), Relative (..\\App\\tool.exe), UNC (\\\\server\\share\\…), or %ENV% (%SystemRoot%\\…).',
    urlHelp: 'HTTP(S) URL such as https://example.com/docs.',
    fieldDirectory: 'Target is a folder',
    fieldRunAsAdmin: 'Run as Administrator (UAC)',
    fieldWorkingDir: 'Working Directory',
    fieldWindowMode: 'Window Mode',
    windowNormal: 'Normal (1)',
    windowMaximized: 'Maximized (3)',
    windowMinimized: 'Minimized (7)',
    fieldArguments: 'Arguments',
    fieldDescription: 'Description / Comment',
    fieldIcon: 'Icon Location',
    fieldIconIndex: 'Icon Index',
    fieldHotkey: 'Hotkey',
    clear: 'Clear',
    fieldFilename: 'Download Filename',
    livePreview: 'Live Preview',
    estimatedSize: 'Estimated Size',
    staticAuditPreview: 'Static Audit',
    downloadShortcut: 'Download Shortcut',
    inspectGenerated: 'Inspect Generated File',
    resetForm: 'Reset Form',
    diffTitle: 'Compare Two Shortcuts',
    diffSubtitle: 'Inspect field-by-field differences across targets, flags, forensics, and risk scores.',
    loadDemoDiff: 'Load Demo Diff',
    swapSides: 'Swap A ↔ B',
    sideLeft: 'Left (A)',
    sideRight: 'Right (B)',
    useInspected: 'Use Inspected',
    useSanitizedA: 'Sanitized of A',
    diffDropHint: 'Drop a .lnk or .url file here',
    statChanged: 'Changed',
    statSame: 'Unchanged',
    statTotal: 'Total Fields',
    statScoreDelta: 'Risk Score Delta',
    differencesOnly: 'Differences only',
    colGroup: 'Group',
    colField: 'Field',
    colLeft: 'Left (A)',
    colRight: 'Right (B)',
    colStatus: 'Status',
    footerNote: 'LnkAssistant Web · Runs completely in your browser with zero external requests.',
    riskCleanMsg: 'No suspicious indicators detected',
    riskFindingsMsg: '{n} security finding(s) detected',
    legacyDetected: 'Non-ASCII ANSI bytes detected — try:',
    noCommand: '(empty)',
    charsCount: '{n} chars',
    spacesCount: '×{n} spaces',
    metaTarget: 'Target',
    metaWorkingDir: 'Working Dir',
    metaArguments: 'Arguments',
    metaDescription: 'Description',
    metaIcon: 'Icon',
    metaWindow: 'Window Mode',
    metaHotkey: 'Hotkey',
    metaFlags: 'Flags',
    metaCreated: 'Created (UTC)',
    metaModified: 'Modified (UTC)',
    metaAccessed: 'Accessed (UTC)',
    flagAdmin: 'Run as Admin (UAC)',
    flagFolder: 'Folder Target',
    flagStandard: 'Standard File',
    trackerTitle: 'TrackerDataBlock Forensics (UUIDv1)',
    overlayTitle: 'Trailing Overlay Data',
    terminalOrGap: 'Terminal block / unmapped byte',
    pageOf: 'Page {cur} / {total}',
    targetTypeDrive: 'Drive Path',
    targetTypeUnc: 'UNC Network',
    targetTypeEnv: '%ENV% Path',
    targetTypeRel: 'Relative Path',
    targetTypeUrl: 'Internet URL',
    targetTypeEmpty: 'Required',
    presetPs: 'PowerShell Script Runner',
    presetAdmin: 'Admin Terminal',
    presetPortable: 'Portable Relative App',
    presetUnc: 'Network Share Folder',
    presetBrowser: 'Browser Profile',
    statusSame: 'Same',
    statusChanged: 'Changed',
    statusAdded: 'Added',
    statusRemoved: 'Removed',
    noDiffRows: 'No differences match the current filter.',
    toastSanitized: 'Saved sanitized .lnk: {actions}',
    toastOverlaySaved: 'Extracted trailing overlay ({size})',
    toastDownloaded: 'Downloaded {name}',
    toastLoadedInGen: 'Loaded shortcut fields into Generate tab',
    toastNeedInspect: 'Load a shortcut in Inspect first',
    toastDemoDiffLoaded: 'Loaded CVE-2025-9491 original (A) vs sanitized (B)',
    riskLevels: {
      Clean: 'Clean',
      Low: 'Low',
      Medium: 'Medium',
      High: 'High',
      Critical: 'Critical',
    },
    categories: {
      header: 'Header',
      idlist: 'IDList',
      linkinfo: 'LinkInfo',
      strings: 'Strings',
      extradata: 'ExtraData',
      overlay: 'Overlay',
    },
  },
  zh: {
    privacyBadge: '100% 本地解析 · 零上传',
    brandSubtitle: 'MS-SHLLINK (.lnk) 与 .url 快捷方式取证分析、安全审计与生成工具',
    tabInspect: '检查分析',
    tabGenerate: '生成快捷方式',
    tabDiff: '对比差异',
    dropTitle: '拖放 .lnk 或 .url 文件到此处进行安全检查',
    dropSubtitle: '完全在浏览器本地解析 — 绝不执行目标程序，文件绝不离开您的设备。',
    openFile: '打开文件…',
    demoLabel: '内置示例',
    demoCve2025: '高危 CVE-2025-9491 填充 + 尾部载荷 (.lnk)',
    demoBenign: '正常记事本快捷方式 (.lnk)',
    demoForensic: '取证 %ENV% + Tracker UUIDv1 (.lnk)',
    demoUrl: '风险互联网快捷方式 (.url)',
    loadDemo: '加载示例文件',
    encodingLabel: '传统 ANSI 编码',
    emptyFeat1Title: '静态安全审计',
    emptyFeat1Desc: '自动识别 CVE-2025-9491 空白填充、LOLBins、Base64 混淆、NTLM 图标泄露、路径冲突与尾部附加数据。',
    emptyFeat2Title: '深度数字取证',
    emptyFeat2Desc: '解码 TrackerDataBlock UUIDv1 MAC 地址、UTC 创建时间、时钟序列，以及 Shell Item 0xbeef0004 MFT 索引与 DOS 时间戳。',
    emptyFeat3Title: '交互式十六进制字节图',
    emptyFeat3Desc: '按 MS-SHLLINK 结构着色并与解析树双向联动 — 点击任意字段高亮定位字节，点击任意字节反查所属字段。',
    copy: '复制',
    copied: '已复制到剪贴板',
    copyFailed: '复制失败',
    editInGenerate: '在生成器中编辑',
    saveSanitized: '保存净化版 .lnk',
    exportJson: '导出 JSON',
    exportMd: '导出 Markdown',
    extractOverlay: '提取尾部附加数据',
    effectiveCommand: '实际执行命令',
    revealWhitespace: '显示隐藏空白/控制字符',
    parsedSections: '结构解析树',
    filterFieldsPlaceholder: '搜索字段或值…',
    expandAll: '全部展开',
    collapseAll: '全部折叠',
    hexByteMap: '交互式十六进制字节图',
    hexHint: '点击左侧字段或右侧任意字节可双向高亮定位',
    genTitle: '创建 Windows 快捷方式',
    genSubtitle: '完全离线生成干净的 Unicode .lnk 或 .url 文件。',
    presetsLabel: '常用预设',
    fieldTarget: '目标路径',
    fieldUrl: '目标网址 (URL)',
    targetHelp: '请勿加引号：本地盘符 (C:\\…)、相对路径 (..\\App\\tool.exe)、UNC 网络路径 (\\\\server\\share\\…) 或环境变量 (%SystemRoot%\\…)。',
    urlHelp: '输入网址，例如 https://example.com/docs。',
    fieldDirectory: '目标是文件夹',
    fieldRunAsAdmin: '以管理员身份运行 (UAC)',
    fieldWorkingDir: '起始位置（工作目录）',
    fieldWindowMode: '窗口运行方式',
    windowNormal: '常规窗口 (1)',
    windowMaximized: '最大化 (3)',
    windowMinimized: '最小化 (7)',
    fieldArguments: '启动参数',
    fieldDescription: '备注 / 说明',
    fieldIcon: '图标路径',
    fieldIconIndex: '图标索引',
    fieldHotkey: '快捷键',
    clear: '清除',
    fieldFilename: '下载文件名',
    livePreview: '实时预览',
    estimatedSize: '预计文件大小',
    staticAuditPreview: '静态审计预览',
    downloadShortcut: '下载快捷方式',
    inspectGenerated: '立即检查生成结果',
    resetForm: '重置表单',
    diffTitle: '快捷方式逐项对比',
    diffSubtitle: '逐字段对比两个快捷方式的目标、标志位、取证元数据与安全评分变化。',
    loadDemoDiff: '加载示例对比',
    swapSides: '互换 A ↔ B',
    sideLeft: '左侧 (A)',
    sideRight: '右侧 (B)',
    useInspected: '使用当前检查文件',
    useSanitizedA: '使用 A 的净化版',
    diffDropHint: '拖放 .lnk 或 .url 文件到此处',
    statChanged: '差异项',
    statSame: '一致项',
    statTotal: '总对比项',
    statScoreDelta: '风险分变化',
    differencesOnly: '仅显示差异项',
    colGroup: '分组',
    colField: '字段',
    colLeft: '左侧 (A)',
    colRight: '右侧 (B)',
    colStatus: '状态',
    footerNote: 'LnkAssistant Web · 纯前端零依赖运行，绝不发送任何外部请求。',
    riskCleanMsg: '未发现可疑风险特征',
    riskFindingsMsg: '检测到 {n} 项安全风险提示',
    legacyDetected: '检测到非 ASCII 传统编码字节，建议尝试：',
    noCommand: '(无)',
    charsCount: '{n} 字符',
    spacesCount: '×{n} 空格',
    metaTarget: '目标路径',
    metaWorkingDir: '工作目录',
    metaArguments: '参数',
    metaDescription: '备注说明',
    metaIcon: '图标位置',
    metaWindow: '窗口模式',
    metaHotkey: '快捷键',
    metaFlags: '属性标志',
    metaCreated: '创建时间 (UTC)',
    metaModified: '修改时间 (UTC)',
    metaAccessed: '访问时间 (UTC)',
    flagAdmin: '管理员提权 (UAC)',
    flagFolder: '文件夹目标',
    flagStandard: '普通文件',
    trackerTitle: 'TrackerDataBlock 取证信息 (UUIDv1)',
    overlayTitle: '尾部附加数据 (Overlay)',
    terminalOrGap: '结束块 / 未映射字节',
    pageOf: '第 {cur} / {total} 页',
    targetTypeDrive: '本地路径',
    targetTypeUnc: 'UNC 共享',
    targetTypeEnv: '环境变量',
    targetTypeRel: '相对路径',
    targetTypeUrl: '网址 URL',
    targetTypeEmpty: '必填',
    presetPs: 'PowerShell 脚本启动器',
    presetAdmin: '管理员终端',
    presetPortable: '便携相对路径应用',
    presetUnc: '网络共享文件夹',
    presetBrowser: '浏览器独立配置',
    statusSame: '相同',
    statusChanged: '已变更',
    statusAdded: '新增',
    statusRemoved: '已移除',
    noDiffRows: '当前筛选条件下没有差异项。',
    toastSanitized: '已保存净化版 .lnk：{actions}',
    toastOverlaySaved: '已提取尾部附加数据 ({size})',
    toastDownloaded: '已下载 {name}',
    toastLoadedInGen: '已将快捷方式字段载入生成器',
    toastNeedInspect: '请先在“检查分析”中打开一个文件',
    toastDemoDiffLoaded: '已载入 CVE-2025-9491 原始文件 (A) 与净化版 (B)',
    riskLevels: {
      Clean: '安全 Clean',
      Low: '低风险 Low',
      Medium: '中风险 Medium',
      High: '高风险 High',
      Critical: '严重 Critical',
    },
    categories: {
      header: '头部 Header',
      idlist: 'ID 列表',
      linkinfo: '链接信息',
      strings: '字符串区',
      extradata: '扩展块',
      overlay: '尾部载荷',
    },
  },
};

const PRESETS = [
  {
    id: 'ps',
    labelKey: 'presetPs',
    format: 'lnk',
    fileName: 'RunScript.lnk',
    target: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    workingDir: '%USERPROFILE%\\Scripts',
    arguments: '-NoProfile -ExecutionPolicy Bypass -File ".\\run.ps1"',
    description: 'Run local PowerShell maintenance script',
    icon: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    iconIndex: 0,
    show: 1,
    hotKey: 0,
    directory: false,
    runAsAdmin: false,
  },
  {
    id: 'admin',
    labelKey: 'presetAdmin',
    format: 'lnk',
    fileName: 'AdminTerminal.lnk',
    target: '%SystemRoot%\\System32\\cmd.exe',
    workingDir: 'C:\\',
    arguments: '/k title Admin Terminal',
    description: 'Elevated Command Prompt',
    icon: '%SystemRoot%\\System32\\cmd.exe',
    iconIndex: 0,
    show: 1,
    hotKey: 0x0654, // Ctrl + Alt + T
    directory: false,
    runAsAdmin: true,
  },
  {
    id: 'portable',
    labelKey: 'presetPortable',
    format: 'lnk',
    fileName: 'LaunchApp.lnk',
    target: '..\\App\\PortableTool.exe',
    workingDir: '..\\App',
    arguments: '--portable',
    description: 'Portable relative application launcher',
    icon: '..\\App\\PortableTool.exe',
    iconIndex: 0,
    show: 1,
    hotKey: 0,
    directory: false,
    runAsAdmin: false,
  },
  {
    id: 'unc',
    labelKey: 'presetUnc',
    format: 'lnk',
    fileName: 'SharedReports.lnk',
    target: '\\\\fileserver\\shared\\Reports',
    workingDir: '',
    arguments: '',
    description: 'Team shared reports folder',
    icon: '%SystemRoot%\\System32\\shell32.dll',
    iconIndex: 3,
    show: 1,
    hotKey: 0,
    directory: true,
    runAsAdmin: false,
  },
  {
    id: 'browser',
    labelKey: 'presetBrowser',
    format: 'lnk',
    fileName: 'WorkBrowser.lnk',
    target: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    workingDir: '',
    arguments: '--profile-directory="Profile 1" https://example.com',
    description: 'Work Browser Profile',
    icon: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    iconIndex: 0,
    show: 3,
    hotKey: 0,
    directory: false,
    runAsAdmin: false,
  },
];

// ==================== Application State ====================
const state = {
  lang: 'en',
  theme: 'light',
  themeManual: false,
  activeTab: 'inspect',
  inspect: {
    fileName: '',
    bytes: null,
    encoding: 'windows-1252',
    report: null,
    fieldEntries: [],
    byteCategories: [],
    selectedFieldId: null,
    cursorByte: null,
    hexPage: 0,
    hexByteEls: new Map(),
    hexCharEls: new Map(),
  },
  generate: {
    format: 'lnk',
    filenameDirty: false,
  },
  diff: {
    a: null, // { fileName, bytes, report }
    b: null,
    onlyDiff: false,
  },
};

// ==================== DOM & Safe Utilities ====================
const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function storageGet(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore restricted storage environments
  }
}

function t(key, vars = null) {
  const dict = I18N[state.lang] || I18N.en;
  let str = dict[key] ?? I18N.en[key] ?? key;
  if (vars && typeof str === 'string') {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function hexOff(n, width = 4) {
  return '0x' + (n >>> 0).toString(16).toUpperCase().padStart(width, '0');
}

function stemName(fileName) {
  return String(fileName || 'shortcut').replace(/\.(lnk|url)$/i, '') || 'shortcut';
}

function downloadBlob(bytesOrText, fileName, mime = 'application/octet-stream') {
  const blob =
    bytesOrText instanceof Uint8Array
      ? new Blob([bytesOrText], { type: mime })
      : new Blob([String(bytesOrText)], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    showToast(t('copied'), 'success');
  } catch {
    showToast(t('copyFailed'), 'error');
  }
}

function showToast(message, kind = 'info') {
  const container = $('toast-container');
  const toast = el('div', `toast${kind === 'error' ? ' is-error' : kind === 'success' ? ' is-success' : ''}`, message);
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 3800);
}

function riskClass(level) {
  return ['risk-clean', 'risk-low', 'risk-medium', 'risk-high', 'risk-critical'][level] || 'risk-clean';
}

function riskLabel(levelName) {
  const map = I18N[state.lang]?.riskLevels || I18N.en.riskLevels;
  return map[levelName] || levelName;
}

function categoryLabel(cat) {
  const map = I18N[state.lang]?.categories || I18N.en.categories;
  return map[cat] || cat;
}

function windowModeText(show) {
  if (show === 3) return t('windowMaximized');
  if (show === 7) return t('windowMinimized');
  return t('windowNormal');
}

// ==================== Theme & Language ====================
function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.dataset.theme = theme;
  $('theme-icon-sun').hidden = theme !== 'dark';
  $('theme-icon-moon').hidden = theme === 'dark';
}

function initTheme() {
  const saved = storageGet('lnkassistant.theme');
  const mql = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  if (saved === 'light' || saved === 'dark') {
    state.themeManual = true;
    applyTheme(saved);
  } else {
    applyTheme(mql && mql.matches ? 'dark' : 'light');
  }
  if (mql && typeof mql.addEventListener === 'function') {
    mql.addEventListener('change', (ev) => {
      if (!state.themeManual) applyTheme(ev.matches ? 'dark' : 'light');
    });
  }
  $('theme-toggle').addEventListener('click', () => {
    state.themeManual = true;
    const next = state.theme === 'dark' ? 'light' : 'dark';
    storageSet('lnkassistant.theme', next);
    applyTheme(next);
  });
}

function applyI18n() {
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  $('lang-toggle-label').textContent = state.lang === 'zh' ? 'EN' : '中文';

  for (const node of document.querySelectorAll('[data-i18n]')) {
    const key = node.dataset.i18n;
    if (key) node.textContent = t(key);
  }
  for (const node of document.querySelectorAll('[data-i18n-placeholder]')) {
    const key = node.dataset.i18nPlaceholder;
    if (key) node.setAttribute('placeholder', t(key));
  }

  renderGeneratePresets();
  updateGenerateFormatUI();
  updateGeneratePreview();
  if (state.inspect.report) renderInspectReport();
  renderDiffState();
}

function initLanguage() {
  const saved = storageGet('lnkassistant.lang');
  if (saved === 'en' || saved === 'zh') {
    state.lang = saved;
  } else {
    const nav = (navigator.language || 'en').toLowerCase();
    state.lang = nav.startsWith('zh') ? 'zh' : 'en';
  }
  $('lang-toggle').addEventListener('click', () => {
    state.lang = state.lang === 'en' ? 'zh' : 'en';
    storageSet('lnkassistant.lang', state.lang);
    applyI18n();
  });
}

// ==================== Navigation Tabs ====================
function switchTab(tabId) {
  state.activeTab = tabId;
  for (const btn of document.querySelectorAll('.nav-tab')) {
    const active = btn.dataset.tab === tabId;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  }
  $('view-inspect').hidden = tabId !== 'inspect';
  $('view-generate').hidden = tabId !== 'generate';
  $('view-diff').hidden = tabId !== 'diff';
}

function initTabs() {
  for (const btn of document.querySelectorAll('.nav-tab')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }
}

// ==================== File Reading Helper ====================
async function readFileAsBytes(file) {
  const buf = await file.arrayBuffer();
  return { fileName: file.name, bytes: new Uint8Array(buf) };
}

function wireDropzone(dropEl, inputEl, onFile) {
  dropEl.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropEl.classList.add('is-dragover');
  });
  dropEl.addEventListener('dragleave', () => {
    dropEl.classList.remove('is-dragover');
  });
  dropEl.addEventListener('drop', async (e) => {
    e.preventDefault();
    dropEl.classList.remove('is-dragover');
    const file = e.dataTransfer?.files?.[0];
    if (file) onFile(await readFileAsBytes(file));
  });
  inputEl.addEventListener('change', async () => {
    const file = inputEl.files?.[0];
    if (file) {
      onFile(await readFileAsBytes(file));
      inputEl.value = '';
    }
  });
}

// ==================== Inspect Tab ====================
function initEncodingSelect() {
  const sel = $('encoding-select');
  clearNode(sel);
  for (const enc of LEGACY_ENCODINGS) {
    const opt = document.createElement('option');
    opt.value = enc.encoding;
    opt.textContent = enc.label;
    sel.appendChild(opt);
  }
  sel.value = state.inspect.encoding;
  sel.addEventListener('change', () => {
    state.inspect.encoding = sel.value;
    if (state.inspect.bytes) parseAndRenderInspect();
  });
}

function loadInspectData(fileName, bytes) {
  state.inspect.fileName = fileName;
  state.inspect.bytes = bytes;
  state.inspect.selectedFieldId = null;
  state.inspect.cursorByte = null;
  state.inspect.hexPage = 0;
  parseAndRenderInspect();
}

function parseAndRenderInspect() {
  const errEl = $('inspect-error');
  errEl.hidden = true;
  errEl.textContent = '';

  try {
    const report = parseShortcut(state.inspect.bytes, {
      encoding: state.inspect.encoding,
      fileName: state.inspect.fileName,
    });
    state.inspect.report = report;
    $('inspect-empty').hidden = true;
    $('inspect-content').hidden = false;
    renderInspectReport();
  } catch (err) {
    state.inspect.report = null;
    $('inspect-content').hidden = true;
    $('inspect-empty').hidden = false;
    errEl.textContent = err instanceof Error ? err.message : String(err);
    errEl.hidden = false;
  }
}

function renderEffectiveCommand(cmd) {
  const pre = $('effective-cmd-text');
  const meta = $('effective-cmd-meta');
  const wsWrap = $('effective-cmd-ws-wrap');
  const wsToggle = $('effective-cmd-ws-toggle');
  clearNode(pre);

  if (!cmd) {
    pre.textContent = t('noCommand');
    meta.textContent = '';
    wsWrap.hidden = true;
    return;
  }

  meta.textContent = t('charsCount', { n: cmd.length });
  const hasHiddenWs = /[\r\n\t]|[ ]{8,}/.test(cmd);
  wsWrap.hidden = !hasHiddenWs;

  if (!hasHiddenWs || !wsToggle.checked) {
    pre.textContent = cmd;
    return;
  }

  // Safely visualize whitespace/control runs using text nodes and styled spans (zero innerHTML)
  const re = /([ ]{4,})|(\t)|(\r)|(\n)/g;
  let lastIdx = 0;
  let match;
  while ((match = re.exec(cmd)) !== null) {
    if (match.index > lastIdx) {
      pre.appendChild(document.createTextNode(cmd.slice(lastIdx, match.index)));
    }
    if (match[1]) {
      pre.appendChild(el('span', 'ws-marker', `[${t('spacesCount', { n: match[1].length })}]`));
    } else if (match[2]) {
      pre.appendChild(el('span', 'ws-marker', '⇥'));
    } else if (match[3]) {
      pre.appendChild(el('span', 'ws-marker', '␍'));
    } else if (match[4]) {
      pre.appendChild(el('span', 'ws-marker', '↵'));
    }
    lastIdx = re.lastIndex;
  }
  if (lastIdx < cmd.length) {
    pre.appendChild(document.createTextNode(cmd.slice(lastIdx)));
  }
}

function renderLegacySuggestions(report) {
  const box = $('legacy-suggestions');
  clearNode(box);
  if (!report.hasLegacyNonAscii || !report.legacyCandidates || report.legacyCandidates.length === 0) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.appendChild(el('span', 'control-label', t('legacyDetected')));
  for (const cand of report.legacyCandidates.slice(0, 4)) {
    const btn = el('button', 'btn-xs', `${cand.encoding}: ${cand.preview}`);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      state.inspect.encoding = cand.encoding;
      $('encoding-select').value = cand.encoding;
      parseAndRenderInspect();
    });
    box.appendChild(btn);
  }
}

function renderInspectReport() {
  const report = state.inspect.report;
  const bytes = state.inspect.bytes;
  if (!report || !bytes) return;

  renderLegacySuggestions(report);

  // Header & Actions
  $('inspect-format-badge').textContent = report.format.toUpperCase();
  $('inspect-file-name').textContent = state.inspect.fileName;
  $('inspect-file-size').textContent = formatBytes(report.fileSize);
  $('inspect-sha256').textContent = report.fileSha256;

  const sanitizeBtn = $('btn-sanitize');
  sanitizeBtn.hidden = report.format !== 'lnk';

  const overlayBtn = $('btn-extract-overlay');
  if (report.trailingSize > 0) {
    overlayBtn.hidden = false;
    overlayBtn.textContent = `${t('extractOverlay')} (${formatBytes(report.trailingSize)})`;
  } else {
    overlayBtn.hidden = true;
  }

  // Risk Audit Banner
  const audit = report.audit;
  const banner = $('risk-banner');
  banner.className = `risk-banner ${riskClass(audit.level)}`;
  $('risk-level-badge').textContent = riskLabel(audit.levelName);
  $('risk-score-text').textContent = `${audit.score} / 100`;
  $('risk-score-fill').style.width = `${Math.max(0, Math.min(100, audit.score))}%`;
  $('risk-summary-text').textContent =
    audit.findings.length === 0
      ? t('riskCleanMsg')
      : t('riskFindingsMsg', { n: audit.findings.length });

  const findingsList = $('risk-findings-list');
  clearNode(findingsList);
  for (const f of audit.findings) {
    const li = el('li', 'finding-item');
    const top = el('div', 'finding-top');
    top.appendChild(el('span', `finding-sev ${riskClass(f.severity)}`, riskLabel(f.severityName)));
    top.appendChild(el('code', 'finding-rule', f.ruleId));
    top.appendChild(el('span', 'finding-title', f.title));
    li.appendChild(top);
    li.appendChild(el('div', 'finding-detail', f.detail));
    findingsList.appendChild(li);
  }

  // Effective Command
  renderEffectiveCommand(report.effectiveCommand);

  // Summary Metadata Grid
  const grid = $('summary-grid');
  clearNode(grid);
  const link = report.link;
  const flagLabels = [];
  if (link.runAsAdmin) flagLabels.push(t('flagAdmin'));
  if (link.directory) flagLabels.push(t('flagFolder'));
  if (flagLabels.length === 0) flagLabels.push(t('flagStandard'));

  const tiles = [
    [t('metaTarget'), link.target || '—'],
    [t('metaWorkingDir'), link.workingDir || '—'],
    [t('metaArguments'), link.arguments || '—'],
    [t('metaDescription'), link.description || '—'],
    [t('metaIcon'), link.icon ? `${link.icon} (${link.iconIndex})` : '—'],
    [t('metaWindow'), windowModeText(link.show)],
    [t('metaHotkey'), link.hotKeyText || 'None'],
    [t('metaFlags'), flagLabels.join(' · ')],
    [t('metaCreated'), report.createdUtc],
    [t('metaModified'), report.modifiedUtc],
    [t('metaAccessed'), report.accessedUtc],
  ];
  for (const [label, val] of tiles) {
    const tile = el('div', 'meta-tile');
    tile.appendChild(el('span', 'meta-tile-label', label));
    tile.appendChild(el('span', 'meta-tile-value', val));
    grid.appendChild(tile);
  }

  // Forensic Strip (Tracker / Overlay)
  const fStrip = $('forensic-strip');
  clearNode(fStrip);
  if (report.tracker?.valid) {
    const card = el('div', 'forensic-chip');
    card.appendChild(el('div', 'forensic-chip-title', t('trackerTitle')));
    card.appendChild(el('div', 'forensic-chip-line', `Machine: ${report.tracker.machineId || '—'} · ClockSeq: ${report.tracker.clockSequence}`));
    if (report.tracker.macAddress) {
      card.appendChild(
        el(
          'div',
          'forensic-chip-line',
          `MAC: ${report.tracker.macAddress}${report.tracker.multicastOrLocal ? ' (local/random)' : ''} · UTC: ${report.tracker.createdUtc || '—'}`
        )
      );
    }
    fStrip.appendChild(card);
  }
  if (report.trailingSize > 0) {
    const card = el('div', 'forensic-chip is-overlay');
    card.appendChild(el('div', 'forensic-chip-title', t('overlayTitle')));
    card.appendChild(
      el('div', 'forensic-chip-line', `Offset: ${hexOff(report.trailingOffset)} · Size: ${report.trailingSize} B · Magic: ${report.overlayMagic}`)
    );
    card.appendChild(el('div', 'forensic-chip-line', `SHA-256: ${report.overlaySha256}`));
    fStrip.appendChild(card);
  }
  fStrip.hidden = fStrip.childElementCount === 0;

  // Build Byte Category Map & Structure Tree
  buildSectionIndexAndTree(report, bytes);
  renderHexLegend(report);
  renderHexPage();
  applyTreeFilter();

  // Re-apply active selection if any
  if (state.inspect.selectedFieldId !== null) {
    const existing = state.inspect.fieldEntries.find((e) => e.id === state.inspect.selectedFieldId);
    if (existing) {
      highlightSelection(existing, state.inspect.cursorByte, false, false);
    } else {
      state.inspect.selectedFieldId = null;
    }
  }
}

function buildSectionIndexAndTree(report, bytes) {
  const container = $('sections-container');
  clearNode(container);

  const byteCats = new Array(bytes.length).fill('');
  const entries = [];
  let nextId = 0;

  report.sections.forEach((sec, secIdx) => {
    const cat = sec.category || 'header';
    if (sec.span) {
      const end = Math.min(bytes.length, sec.span.offset + sec.span.length);
      for (let i = Math.max(0, sec.span.offset); i < end; i++) {
        byteCats[i] = cat;
      }
    }

    const details = document.createElement('details');
    details.className = 'sec-details';
    details.open = true;

    const summary = document.createElement('summary');
    summary.className = 'sec-summary';
    const left = el('span', 'sec-summary-left');
    left.appendChild(el('span', 'sec-caret', '▸'));
    left.appendChild(el('span', `sec-dot cat-${cat}`));
    left.appendChild(el('span', '', sec.title));
    summary.appendChild(left);

    const spanLabel = sec.span
      ? `${hexOff(sec.span.offset)}–${hexOff(sec.span.offset + sec.span.length - 1)} · ${sec.fields.length}`
      : `${sec.fields.length}`;
    summary.appendChild(el('span', 'sec-meta', spanLabel));
    details.appendChild(summary);

    const fieldList = el('div', 'field-list');

    sec.fields.forEach((field, fieldIdx) => {
      const id = nextId++;
      const row = el('div', 'field-row');
      row.dataset.fieldId = String(id);
      row.tabIndex = 0;

      row.appendChild(el('div', 'field-name', field.name));
      row.appendChild(el('div', 'field-val', field.value));

      const right = el('div', 'field-right');
      if (field.span) {
        right.appendChild(el('span', 'field-span', `${hexOff(field.span.offset)} (${field.span.length}B)`));
      }
      const copyBtn = el('button', 'btn-xs', t('copy'));
      copyBtn.type = 'button';
      copyBtn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        copyText(field.value);
      });
      right.appendChild(copyBtn);
      row.appendChild(right);

      const entry = {
        id,
        secIdx,
        fieldIdx,
        category: cat,
        sectionTitle: sec.title,
        name: field.name,
        value: field.value,
        span: field.span || null,
        rowEl: row,
        detailsEl: details,
      };
      entries.push(entry);

      const onSelect = () => selectField(entry);
      row.addEventListener('click', onSelect);
      row.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          onSelect();
        }
      });

      fieldList.appendChild(row);
    });

    details.appendChild(fieldList);
    container.appendChild(details);
  });

  state.inspect.byteCategories = byteCats;
  state.inspect.fieldEntries = entries;
}

function applyTreeFilter() {
  const q = ($('tree-filter-input').value || '').trim().toLowerCase();
  const detailsEls = $('sections-container').querySelectorAll('.sec-details');
  for (const details of detailsEls) {
    let visibleCount = 0;
    for (const row of details.querySelectorAll('.field-row')) {
      const id = Number(row.dataset.fieldId);
      const entry = state.inspect.fieldEntries[id];
      const match =
        !q ||
        entry.name.toLowerCase().includes(q) ||
        entry.value.toLowerCase().includes(q) ||
        entry.sectionTitle.toLowerCase().includes(q);
      row.hidden = !match;
      if (match) visibleCount++;
    }
    details.hidden = visibleCount === 0;
  }
}

function renderHexLegend(report) {
  const legend = $('hex-legend');
  clearNode(legend);
  const seen = new Set();
  for (const sec of report.sections) {
    const cat = sec.category || 'header';
    if (seen.has(cat)) continue;
    seen.add(cat);
    const chip = el('button', 'legend-chip');
    chip.type = 'button';
    chip.appendChild(el('span', `sec-dot cat-${cat}`));
    chip.appendChild(el('span', '', categoryLabel(cat)));
    chip.addEventListener('click', () => {
      if (sec.span) {
        jumpToHexOffset(sec.span.offset);
        const firstEntry = state.inspect.fieldEntries.find((e) => e.category === cat && e.span);
        if (firstEntry) selectField(firstEntry);
      }
    });
    legend.appendChild(chip);
  }
}

function renderHexPage() {
  const bytes = state.inspect.bytes;
  const grid = $('hex-grid');
  clearNode(grid);
  state.inspect.hexByteEls.clear();
  state.inspect.hexCharEls.clear();
  if (!bytes) return;

  const totalPages = Math.max(1, Math.ceil(bytes.length / HEX_PAGE_SIZE));
  state.inspect.hexPage = Math.max(0, Math.min(state.inspect.hexPage, totalPages - 1));
  const start = state.inspect.hexPage * HEX_PAGE_SIZE;
  const end = Math.min(bytes.length, start + HEX_PAGE_SIZE);

  const pager = $('hex-pager');
  if (totalPages > 1) {
    pager.hidden = false;
    $('hex-page-info').textContent = t('pageOf', { cur: state.inspect.hexPage + 1, total: totalPages });
    $('hex-prev-btn').disabled = state.inspect.hexPage === 0;
    $('hex-next-btn').disabled = state.inspect.hexPage >= totalPages - 1;
  } else {
    pager.hidden = true;
  }

  const frag = document.createDocumentFragment();
  const cats = state.inspect.byteCategories;

  for (let rowOff = start; rowOff < end; rowOff += 16) {
    const row = el('div', 'hex-row');
    row.appendChild(el('span', 'hex-offset', rowOff.toString(16).toUpperCase().padStart(8, '0')));

    const bytesWrap = el('span', 'hex-bytes');
    const asciiWrap = el('span', 'hex-ascii');

    for (let col = 0; col < 16; col++) {
      const off = rowOff + col;
      if (off >= end) {
        const padB = el('span', `hex-byte${col === 7 ? ' gap-after' : ''}`, '  ');
        padB.style.pointerEvents = 'none';
        bytesWrap.appendChild(padB);
        continue;
      }
      const b = bytes[off];
      const cat = cats[off];
      const catCls = cat ? ` cat-${cat}` : '';
      const bEl = el('span', `hex-byte${catCls}${col === 7 ? ' gap-after' : ''}`, b.toString(16).padStart(2, '0'));
      bEl.dataset.offset = String(off);

      const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      const cEl = el('span', `hex-char${catCls}`, ch);
      cEl.dataset.offset = String(off);

      state.inspect.hexByteEls.set(off, bEl);
      state.inspect.hexCharEls.set(off, cEl);
      bytesWrap.appendChild(bEl);
      asciiWrap.appendChild(cEl);
    }

    row.appendChild(bytesWrap);
    row.appendChild(asciiWrap);
    frag.appendChild(row);
  }

  grid.appendChild(frag);
  applyHexHighlights();
}

function applyHexHighlights() {
  for (const node of $('hex-grid').querySelectorAll('.is-selected, .is-cursor')) {
    node.classList.remove('is-selected', 'is-cursor');
  }

  const entry =
    state.inspect.selectedFieldId !== null
      ? state.inspect.fieldEntries[state.inspect.selectedFieldId]
      : null;

  if (entry && entry.span) {
    const start = entry.span.offset;
    const end = start + entry.span.length;
    for (let off = start; off < end; off++) {
      const bEl = state.inspect.hexByteEls.get(off);
      const cEl = state.inspect.hexCharEls.get(off);
      if (bEl) bEl.classList.add('is-selected');
      if (cEl) cEl.classList.add('is-selected');
    }
  }

  if (state.inspect.cursorByte !== null) {
    const bEl = state.inspect.hexByteEls.get(state.inspect.cursorByte);
    const cEl = state.inspect.hexCharEls.get(state.inspect.cursorByte);
    if (bEl) bEl.classList.add('is-cursor');
    if (cEl) cEl.classList.add('is-cursor');
  }
}

function jumpToHexOffset(offset) {
  const targetPage = Math.floor(offset / HEX_PAGE_SIZE);
  if (targetPage !== state.inspect.hexPage) {
    state.inspect.hexPage = targetPage;
    renderHexPage();
  }
  const targetEl = state.inspect.hexByteEls.get(offset);
  if (targetEl) {
    targetEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
}

function findOwnerField(offset) {
  let best = null;
  for (const entry of state.inspect.fieldEntries) {
    if (!entry.span) continue;
    const s = entry.span.offset;
    const e = s + entry.span.length;
    if (offset >= s && offset < e) {
      if (!best || entry.span.length <= best.span.length) {
        best = entry;
      }
    }
  }
  return best;
}

function highlightSelection(entry, cursorByte, scrollHex, scrollTree) {
  for (const prev of $('sections-container').querySelectorAll('.field-row.is-selected')) {
    prev.classList.remove('is-selected');
  }

  state.inspect.selectedFieldId = entry ? entry.id : null;
  state.inspect.cursorByte = cursorByte;

  if (entry) {
    // Ensure visible even if user had a tree filter active
    if (entry.rowEl.hidden) {
      $('tree-filter-input').value = '';
      applyTreeFilter();
    }
    entry.detailsEl.open = true;
    entry.rowEl.classList.add('is-selected');
    if (scrollTree) {
      entry.rowEl.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    if (entry.span) {
      $('hex-selection-info').textContent =
        `${entry.sectionTitle} › ${entry.name} · ${hexOff(entry.span.offset)} (${entry.span.length} B)`;
      const targetPage = Math.floor(entry.span.offset / HEX_PAGE_SIZE);
      if (targetPage !== state.inspect.hexPage) {
        state.inspect.hexPage = targetPage;
        renderHexPage();
      } else {
        applyHexHighlights();
      }
      if (scrollHex) {
        const anchor = state.inspect.hexByteEls.get(entry.span.offset);
        if (anchor) anchor.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    } else {
      $('hex-selection-info').textContent = `${entry.sectionTitle} › ${entry.name}`;
      applyHexHighlights();
    }
  } else if (cursorByte !== null && state.inspect.bytes) {
    const val = state.inspect.bytes[cursorByte];
    $('hex-selection-info').textContent =
      `${hexOff(cursorByte)} · 0x${val.toString(16).padStart(2, '0').toUpperCase()} (${val}) · ${t('terminalOrGap')}`;
    applyHexHighlights();
  }
}

function selectField(entry) {
  highlightSelection(entry, null, true, false);
}

function selectByteOffset(offset) {
  const owner = findOwnerField(offset);
  highlightSelection(owner, offset, false, true);
}

function initInspectTab() {
  initEncodingSelect();

  const dropzone = $('inspect-dropzone');
  const fileInput = $('inspect-file-input');

  wireDropzone(dropzone, fileInput, ({ fileName, bytes }) => loadInspectData(fileName, bytes));

  dropzone.addEventListener('click', (e) => {
    if (e.target.closest('button')) return;
    fileInput.click();
  });
  dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  $('inspect-open-btn').addEventListener('click', () => fileInput.click());

  // Also allow dropping anywhere on page when Inspect tab is active
  window.addEventListener('dragover', (e) => {
    if (state.activeTab === 'inspect') e.preventDefault();
  });
  window.addEventListener('drop', async (e) => {
    if (state.activeTab !== 'inspect') return;
    if (e.target.closest('#inspect-dropzone')) return;
    e.preventDefault();
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      const loaded = await readFileAsBytes(file);
      loadInspectData(loaded.fileName, loaded.bytes);
    }
  });

  $('demo-load-btn').addEventListener('click', () => {
    const kind = $('demo-sample-select').value;
    const sample = createDemoSample(kind);
    loadInspectData(sample.fileName, sample.bytes);
  });

  $('inspect-copy-sha-btn').addEventListener('click', () => {
    if (state.inspect.report) copyText(state.inspect.report.fileSha256);
  });

  $('effective-cmd-copy-btn').addEventListener('click', () => {
    if (state.inspect.report) copyText(state.inspect.report.effectiveCommand || '');
  });

  $('effective-cmd-ws-toggle').addEventListener('change', () => {
    if (state.inspect.report) renderEffectiveCommand(state.inspect.report.effectiveCommand);
  });

  $('btn-edit-generate').addEventListener('click', () => {
    if (!state.inspect.report) return;
    populateGenerateFromReport(state.inspect.report, state.inspect.fileName);
    switchTab('generate');
    showToast(t('toastLoadedInGen'), 'success');
  });

  $('btn-sanitize').addEventListener('click', () => {
    const report = state.inspect.report;
    if (!report || report.format !== 'lnk') return;
    try {
      const res = sanitizeLnk(report);
      const outName = `${stemName(state.inspect.fileName)}_sanitized.lnk`;
      downloadBlob(res.bytes, outName, 'application/x-ms-shortcut');
      showToast(t('toastSanitized', { actions: res.actions.join('; ') }), 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  });

  $('btn-export-json').addEventListener('click', () => {
    if (!state.inspect.report) return;
    const json = exportJson(state.inspect.report, state.inspect.fileName);
    const outName = `${stemName(state.inspect.fileName)}.report.json`;
    downloadBlob(json, outName, 'application/json;charset=utf-8');
    showToast(t('toastDownloaded', { name: outName }), 'success');
  });

  $('btn-export-md').addEventListener('click', () => {
    if (!state.inspect.report) return;
    const md = exportMarkdown(state.inspect.report, state.inspect.fileName);
    const outName = `${stemName(state.inspect.fileName)}.report.md`;
    downloadBlob(md, outName, 'text/markdown;charset=utf-8');
    showToast(t('toastDownloaded', { name: outName }), 'success');
  });

  $('btn-extract-overlay').addEventListener('click', () => {
    const report = state.inspect.report;
    const bytes = state.inspect.bytes;
    if (!report || !bytes || report.trailingSize <= 0 || report.trailingOffset < 0) return;
    const overlay = bytes.subarray(report.trailingOffset);
    const outName = `${stemName(state.inspect.fileName)}_overlay.bin`;
    downloadBlob(overlay, outName, 'application/octet-stream');
    showToast(t('toastOverlaySaved', { size: formatBytes(overlay.length) }), 'success');
  });

  $('tree-filter-input').addEventListener('input', applyTreeFilter);
  $('tree-expand-all').addEventListener('click', () => {
    for (const d of $('sections-container').querySelectorAll('.sec-details')) d.open = true;
  });
  $('tree-collapse-all').addEventListener('click', () => {
    for (const d of $('sections-container').querySelectorAll('.sec-details')) d.open = false;
  });

  $('hex-prev-btn').addEventListener('click', () => {
    if (state.inspect.hexPage > 0) {
      state.inspect.hexPage--;
      renderHexPage();
    }
  });
  $('hex-next-btn').addEventListener('click', () => {
    state.inspect.hexPage++;
    renderHexPage();
  });

  const hexGrid = $('hex-grid');
  hexGrid.addEventListener('click', (e) => {
    const target = e.target.closest('[data-offset]');
    if (!target) return;
    const off = Number(target.dataset.offset);
    if (Number.isInteger(off)) selectByteOffset(off);
  });

  hexGrid.addEventListener('mouseover', (e) => {
    const target = e.target.closest('[data-offset]');
    if (!target || !state.inspect.bytes) return;
    const off = Number(target.dataset.offset);
    if (!Number.isInteger(off)) return;
    const val = state.inspect.bytes[off];
    const owner = findOwnerField(off);
    const ownerStr = owner ? `${owner.sectionTitle} › ${owner.name}` : t('terminalOrGap');
    $('hex-hover-info').textContent =
      `Offset ${hexOff(off)} (${off}) · 0x${val.toString(16).padStart(2, '0').toUpperCase()} · ${ownerStr}`;
  });
}

// ==================== Generate Tab ====================
function initHotkeyKeyOptions() {
  const sel = $('gen-hk-key');
  clearNode(sel);
  const items = [['0', 'None']];
  for (let c = 65; c <= 90; c++) items.push([String(c), String.fromCharCode(c)]);
  for (let c = 48; c <= 57; c++) items.push([String(c), String.fromCharCode(c)]);
  for (let f = 1; f <= 24; f++) items.push([String(111 + f), `F${f}`]);
  items.push(['144', 'Num Lock'], ['145', 'Scroll Lock']);
  for (const [val, label] of items) {
    const opt = document.createElement('option');
    opt.value = val;
    opt.textContent = label;
    sel.appendChild(opt);
  }
}

function readHotkeyCode() {
  const vk = parseInt($('gen-hk-key').value, 10) || 0;
  if (!vk) return 0;
  let code = vk & 0xff;
  if ($('gen-hk-ctrl').checked) code |= 0x200;
  if ($('gen-hk-alt').checked) code |= 0x400;
  if ($('gen-hk-shift').checked) code |= 0x100;
  return code;
}

function setHotkeyControls(code) {
  const c = Number(code) || 0;
  const vk = c & 0xff;
  $('gen-hk-ctrl').checked = Boolean(c & 0x200);
  $('gen-hk-alt').checked = Boolean(c & 0x400);
  $('gen-hk-shift').checked = Boolean(c & 0x100);
  $('gen-hk-key').value = String(vk);
  $('gen-hk-text').value = formatHotKey(c);
}

function renderGeneratePresets() {
  const box = $('gen-presets');
  clearNode(box);
  for (const p of PRESETS) {
    const btn = el('button', 'preset-btn', t(p.labelKey));
    btn.type = 'button';
    btn.addEventListener('click', () => applyPreset(p));
    box.appendChild(btn);
  }
}

function applyPreset(p) {
  state.generate.format = p.format || 'lnk';
  state.generate.filenameDirty = false;
  $('gen-target').value = p.target || '';
  $('gen-working-dir').value = p.workingDir || '';
  $('gen-arguments').value = p.arguments || '';
  $('gen-description').value = p.description || '';
  $('gen-icon').value = p.icon || '';
  $('gen-icon-index').value = String(p.iconIndex ?? 0);
  $('gen-show').value = String(p.show ?? 1);
  $('gen-directory').checked = Boolean(p.directory);
  $('gen-run-as-admin').checked = Boolean(p.runAsAdmin);
  setHotkeyControls(p.hotKey || 0);
  $('gen-filename').value = p.fileName || suggestFilename(p.target, state.generate.format);
  updateGenerateFormatUI();
  updateGeneratePreview();
}

function populateGenerateFromReport(report, fileName) {
  state.generate.format = report.format === 'url' ? 'url' : 'lnk';
  state.generate.filenameDirty = true;
  const link = report.link;
  $('gen-target').value = link.target || '';
  $('gen-working-dir').value = link.workingDir || '';
  $('gen-arguments').value = link.arguments || '';
  $('gen-description').value = link.description || '';
  $('gen-icon').value = link.icon || '';
  $('gen-icon-index').value = String(link.iconIndex ?? 0);
  $('gen-show').value = String(link.show === 3 || link.show === 7 ? link.show : 1);
  $('gen-directory').checked = Boolean(link.directory);
  $('gen-run-as-admin').checked = Boolean(link.runAsAdmin);
  setHotkeyControls(link.hotKey || 0);
  const ext = state.generate.format === 'url' ? '.url' : '.lnk';
  $('gen-filename').value = `${stemName(fileName)}${ext}`;
  updateGenerateFormatUI();
  updateGeneratePreview();
}

function updateGenerateFormatUI() {
  const isUrl = state.generate.format === 'url';
  $('gen-format-lnk').classList.toggle('is-active', !isUrl);
  $('gen-format-url').classList.toggle('is-active', isUrl);

  $('gen-lnk-flags-row').hidden = isUrl;
  $('gen-arguments-group').hidden = isUrl;
  $('gen-description-group').hidden = isUrl;
  $('gen-window-group').hidden = isUrl;

  $('gen-target-label').textContent = isUrl ? t('fieldUrl') : t('fieldTarget');
  $('gen-target').placeholder = isUrl ? 'https://example.com' : 'C:\\Windows\\System32\\notepad.exe';
  $('gen-target-help').textContent = isUrl ? t('urlHelp') : t('targetHelp');

  // Keep extension aligned with format
  const curName = $('gen-filename').value.trim();
  if (curName) {
    const ext = isUrl ? '.url' : '.lnk';
    if (!curName.toLowerCase().endsWith(ext)) {
      $('gen-filename').value = `${stemName(curName)}${ext}`;
    }
  }
}

function detectTargetKind(target, format) {
  const s = (target || '').trim();
  if (!s) return t('targetTypeEmpty');
  if (format === 'url') return t('targetTypeUrl');
  const norm = s.replaceAll('/', '\\');
  if (norm.startsWith('\\\\')) return t('targetTypeUnc');
  if (/^[A-Za-z]:\\/.test(norm)) return t('targetTypeDrive');
  if (hasEnvVar(norm)) return t('targetTypeEnv');
  return t('targetTypeRel');
}

function suggestFilename(target, format) {
  const ext = format === 'url' ? '.url' : '.lnk';
  const raw = (target || '').trim();
  if (!raw) return `shortcut${ext}`;
  if (format === 'url') {
    try {
      const host = new URL(raw).hostname.replace(/[^A-Za-z0-9._-]/g, '_');
      if (host) return `${host}${ext}`;
    } catch {
      // Fallback below
    }
  }
  const clean = raw.replaceAll('/', '\\').replace(/\\+$/, '');
  const base = clean.split('\\').pop() || 'shortcut';
  const safe = base.replace(/\.(exe|bat|cmd|ps1|msc|com)$/i, '').replace(/[^A-Za-z0-9._\-\u4e00-\u9fff ]/g, '_').trim();
  return `${safe || 'shortcut'}${ext}`;
}

function buildGeneratePayload() {
  const hotKey = readHotkeyCode();
  $('gen-hk-text').value = formatHotKey(hotKey);
  if (state.generate.format === 'url') {
    return {
      format: 'url',
      url: $('gen-target').value.trim(),
      workingDir: $('gen-working-dir').value.trim(),
      iconFile: $('gen-icon').value.trim(),
      iconIndex: parseInt($('gen-icon-index').value, 10) || 0,
      hotKey,
    };
  }
  return {
    format: 'lnk',
    target: $('gen-target').value.trim(),
    workingDir: $('gen-working-dir').value.trim(),
    arguments: $('gen-arguments').value,
    description: $('gen-description').value,
    icon: $('gen-icon').value.trim(),
    iconIndex: parseInt($('gen-icon-index').value, 10) || 0,
    show: parseInt($('gen-show').value, 10) || 1,
    hotKey,
    directory: $('gen-directory').checked,
    runAsAdmin: $('gen-run-as-admin').checked,
  };
}

function generateCurrentBytes() {
  const payload = buildGeneratePayload();
  const bytes = payload.format === 'url' ? generateUrl(payload) : generateLnk(payload);
  const ext = payload.format === 'url' ? '.url' : '.lnk';
  let fileName = $('gen-filename').value.trim() || suggestFilename(payload.target || payload.url, payload.format);
  if (!fileName.toLowerCase().endsWith(ext)) fileName += ext;
  return { bytes, fileName, payload };
}

function updateGeneratePreview() {
  const payload = buildGeneratePayload();
  const targetStr = payload.format === 'url' ? payload.url : payload.target;
  $('gen-target-type-badge').textContent = detectTargetKind(targetStr, payload.format);

  if (!state.generate.filenameDirty) {
    $('gen-filename').value = suggestFilename(targetStr, payload.format);
  }

  const cmd =
    payload.format === 'url'
      ? payload.url
      : effectiveCommand({ target: payload.target, arguments: payload.arguments });
  $('gen-preview-cmd').textContent = cmd || t('noCommand');

  const errEl = $('gen-preview-error');
  const riskBadge = $('gen-preview-risk');

  if (!targetStr) {
    errEl.hidden = true;
    $('gen-preview-size').textContent = '—';
    riskBadge.textContent = '—';
    riskBadge.className = 'risk-level-pill risk-clean';
    $('gen-download-btn').disabled = true;
    $('gen-inspect-btn').disabled = true;
    return;
  }

  try {
    const { bytes, fileName } = generateCurrentBytes();
    const parsed = parseShortcut(bytes, { fileName });
    errEl.hidden = true;
    $('gen-preview-size').textContent = `${bytes.length} B`;
    riskBadge.textContent = `${riskLabel(parsed.audit.levelName)} (${parsed.audit.score})`;
    riskBadge.className = `risk-level-pill ${riskClass(parsed.audit.level)}`;
    $('gen-download-btn').disabled = false;
    $('gen-inspect-btn').disabled = false;
  } catch (err) {
    errEl.textContent = err instanceof Error ? err.message : String(err);
    errEl.hidden = false;
    $('gen-preview-size').textContent = '—';
    riskBadge.textContent = '—';
    riskBadge.className = 'risk-level-pill risk-clean';
    $('gen-download-btn').disabled = true;
    $('gen-inspect-btn').disabled = true;
  }
}

function resetGenerateForm() {
  state.generate.filenameDirty = false;
  $('gen-target').value = '';
  $('gen-working-dir').value = '';
  $('gen-arguments').value = '';
  $('gen-description').value = '';
  $('gen-icon').value = '';
  $('gen-icon-index').value = '0';
  $('gen-show').value = '1';
  $('gen-directory').checked = false;
  $('gen-run-as-admin').checked = false;
  setHotkeyControls(0);
  $('gen-filename').value = state.generate.format === 'url' ? 'shortcut.url' : 'shortcut.lnk';
  updateGeneratePreview();
}

function initGenerateTab() {
  initHotkeyKeyOptions();
  renderGeneratePresets();

  $('gen-format-lnk').addEventListener('click', () => {
    state.generate.format = 'lnk';
    updateGenerateFormatUI();
    updateGeneratePreview();
  });
  $('gen-format-url').addEventListener('click', () => {
    state.generate.format = 'url';
    updateGenerateFormatUI();
    updateGeneratePreview();
  });

  $('gen-filename').addEventListener('input', () => {
    state.generate.filenameDirty = Boolean($('gen-filename').value.trim());
  });

  $('gen-hk-clear').addEventListener('click', () => {
    setHotkeyControls(0);
    updateGeneratePreview();
  });

  const liveInputs = [
    'gen-target', 'gen-working-dir', 'gen-arguments', 'gen-description',
    'gen-icon', 'gen-icon-index', 'gen-show', 'gen-directory', 'gen-run-as-admin',
    'gen-hk-ctrl', 'gen-hk-alt', 'gen-hk-shift', 'gen-hk-key',
  ];
  for (const id of liveInputs) {
    $(id).addEventListener('input', updateGeneratePreview);
    $(id).addEventListener('change', updateGeneratePreview);
  }

  $('gen-copy-cmd-btn').addEventListener('click', () => {
    const payload = buildGeneratePayload();
    const cmd =
      payload.format === 'url'
        ? payload.url
        : effectiveCommand({ target: payload.target, arguments: payload.arguments });
    copyText(cmd || '');
  });

  $('gen-download-btn').addEventListener('click', () => {
    try {
      const { bytes, fileName, payload } = generateCurrentBytes();
      const mime = payload.format === 'url' ? 'text/plain;charset=utf-8' : 'application/x-ms-shortcut';
      downloadBlob(bytes, fileName, mime);
      showToast(t('toastDownloaded', { name: fileName }), 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  });

  $('gen-inspect-btn').addEventListener('click', () => {
    try {
      const { bytes, fileName } = generateCurrentBytes();
      loadInspectData(fileName, bytes);
      switchTab('inspect');
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  });

  $('gen-reset-btn').addEventListener('click', resetGenerateForm);

  // Start with a clean example ready to edit or download
  applyPreset(PRESETS[0]);
}

// ==================== Diff Tab ====================
function loadDiffSide(side, fileName, bytes) {
  const errEl = $('diff-error');
  errEl.hidden = true;
  try {
    const report = parseShortcut(bytes, { encoding: state.inspect.encoding, fileName });
    state.diff[side] = { fileName, bytes, report };
    renderDiffState();
  } catch (err) {
    errEl.textContent = err instanceof Error ? err.message : String(err);
    errEl.hidden = false;
  }
}

function renderDiffMeta(side) {
  const box = $(side === 'a' ? 'diff-meta-a' : 'diff-meta-b');
  clearNode(box);
  const slot = state.diff[side];
  if (!slot) {
    box.className = 'diff-meta-empty';
    box.textContent = t('diffDropHint');
    return;
  }
  box.className = 'diff-meta-loaded';
  box.appendChild(el('div', 'diff-meta-title', slot.fileName));
  const line = el('div', 'summary-file-row');
  line.appendChild(el('span', 'pill pill-format', slot.report.format.toUpperCase()));
  line.appendChild(el('span', `risk-level-pill ${riskClass(slot.report.audit.level)}`, `${riskLabel(slot.report.audit.levelName)} (${slot.report.audit.score})`));
  line.appendChild(el('span', 'muted-meta mono', formatBytes(slot.report.fileSize)));
  box.appendChild(line);
  box.appendChild(el('div', 'muted-meta mono', `SHA-256: ${slot.report.fileSha256.slice(0, 16)}…`));
}

function statusBadgeText(status) {
  if (status === 'changed') return t('statusChanged');
  if (status === 'added') return t('statusAdded');
  if (status === 'removed') return t('statusRemoved');
  return t('statusSame');
}

function renderDiffState() {
  renderDiffMeta('a');
  renderDiffMeta('b');

  $('diff-use-sanitized-b').hidden = !(state.diff.a && state.diff.a.report.format === 'lnk');
  $('diff-swap-btn').disabled = !(state.diff.a || state.diff.b);

  const resultsCard = $('diff-results');
  if (!state.diff.a || !state.diff.b) {
    resultsCard.hidden = true;
    return;
  }

  resultsCard.hidden = false;
  const diff = diffReports(state.diff.a.report, state.diff.b.report);
  const sameCount = diff.totalCount - diff.changedCount;

  $('diff-stat-changed').textContent = String(diff.changedCount);
  $('diff-stat-same').textContent = String(sameCount);
  $('diff-stat-total').textContent = String(diff.totalCount);

  const deltaEl = $('diff-stat-delta');
  deltaEl.textContent = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : String(diff.scoreDelta);
  deltaEl.style.color =
    diff.scoreDelta < 0 ? 'var(--risk-clean-fg)' : diff.scoreDelta > 0 ? 'var(--risk-critical-fg)' : '';

  const tbody = $('diff-table-body');
  clearNode(tbody);
  const rows = state.diff.onlyDiff ? diff.rows.filter((r) => r.status !== 'same') : diff.rows;

  if (rows.length === 0) {
    const tr = document.createElement('tr');
    const td = el('td', 'muted-meta', t('noDiffRows'));
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const r of rows) {
    const tr = document.createElement('tr');
    if (r.status !== 'same') tr.className = `diff-row-${r.status}`;
    tr.appendChild(el('td', 'muted-meta', r.group));
    tr.appendChild(el('td', '', r.field));
    tr.appendChild(el('td', 'mono-cell', r.a || '—'));
    tr.appendChild(el('td', 'mono-cell', r.b || '—'));

    const statusTd = document.createElement('td');
    const cls =
      r.status === 'changed'
        ? 'risk-medium'
        : r.status === 'added'
          ? 'risk-clean'
          : r.status === 'removed'
            ? 'risk-critical'
            : 'pill-subtle';
    statusTd.appendChild(el('span', `pill ${cls}`, statusBadgeText(r.status)));
    tr.appendChild(statusTd);

    tbody.appendChild(tr);
  }
}

function initDiffTab() {
  wireDropzone($('diff-drop-a'), $('diff-input-a'), ({ fileName, bytes }) => loadDiffSide('a', fileName, bytes));
  wireDropzone($('diff-drop-b'), $('diff-input-b'), ({ fileName, bytes }) => loadDiffSide('b', fileName, bytes));

  const setupCardClick = (cardId, inputId) => {
    const card = $(cardId);
    card.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      $(inputId).click();
    });
    card.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        $(inputId).click();
      }
    });
  };
  setupCardClick('diff-drop-a', 'diff-input-a');
  setupCardClick('diff-drop-b', 'diff-input-b');

  $('diff-open-a').addEventListener('click', () => $('diff-input-a').click());
  $('diff-open-b').addEventListener('click', () => $('diff-input-b').click());

  $('diff-use-current-a').addEventListener('click', () => {
    if (!state.inspect.bytes || !state.inspect.report) {
      showToast(t('toastNeedInspect'), 'error');
      return;
    }
    loadDiffSide('a', state.inspect.fileName, state.inspect.bytes);
  });

  $('diff-use-sanitized-b').addEventListener('click', () => {
    if (!state.diff.a || state.diff.a.report.format !== 'lnk') return;
    try {
      const clean = sanitizeLnk(state.diff.a.report);
      loadDiffSide('b', `${stemName(state.diff.a.fileName)}_sanitized.lnk`, clean.bytes);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), 'error');
    }
  });

  $('diff-load-demo-btn').addEventListener('click', () => {
    const orig = createDemoSample('cve2025');
    const origReport = parseShortcut(orig.bytes, { fileName: orig.fileName });
    const sanitized = sanitizeLnk(origReport);
    state.diff.a = { fileName: orig.fileName, bytes: orig.bytes, report: origReport };
    state.diff.b = {
      fileName: `${stemName(orig.fileName)}_sanitized.lnk`,
      bytes: sanitized.bytes,
      report: parseShortcut(sanitized.bytes, { fileName: `${stemName(orig.fileName)}_sanitized.lnk` }),
    };
    renderDiffState();
    showToast(t('toastDemoDiffLoaded'), 'success');
  });

  $('diff-swap-btn').addEventListener('click', () => {
    const tmp = state.diff.a;
    state.diff.a = state.diff.b;
    state.diff.b = tmp;
    renderDiffState();
  });

  $('diff-only-checkbox').addEventListener('change', (e) => {
    state.diff.onlyDiff = e.target.checked;
    renderDiffState();
  });
}

// ==================== Bootstrap ====================
async function bootstrap() {
  initTheme();
  initLanguage();
  initTabs();
  initInspectTab();
  initGenerateTab();
  initDiffTab();
  applyI18n();

  // Attempt optional WASM acceleration silently; stays on JS parser if not built
  try {
    await initWasm('./lnk_wasm.js');
    const info = getEngineInfo();
    $('engine-badge').textContent = info.wasmReady ? 'WASM' : 'JS';
  } catch {
    $('engine-badge').textContent = 'JS';
  }
}

bootstrap();
