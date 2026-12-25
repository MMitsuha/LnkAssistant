![Lnk Assistant  Windows 快捷方式工具](imgs/banner.svg)

<p align="center">
  <a href="https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml"><img alt="构建、测试与打包" src="https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml/badge.svg?branch=main"></a>
  <img alt="C++20" src="https://img.shields.io/badge/C%2B%2B-20-21567b">
  <img alt="Qt 6.8" src="https://img.shields.io/badge/Qt-6.8-14796e">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="#下载安装">下载安装</a> · <a href="#重写内容">重写内容</a> · <a href="docs/development.md">构建与测试</a>
</p>

**Lnk Assistant** 可以在 Windows、macOS 和 Linux 上查看、安全审计、对比、批量迁移和创建 Windows 快捷方式（`.lnk`）、互联网快捷方式（`.url`）以及 Windows Jump Lists（`.automaticDestinations-ms` / `.customDestinations-ms`）。查看文件时绝不会启动目标程序。

| 查看快捷方式 · Inspect | 创建快捷方式 · Generate |
| :---: | :---: |
| [![从 Weekly notes.lnk 读出的目标路径和参数](imgs/inspect.png)](imgs/inspect.png) | [![为记事本填写文档参数、工作目录和快捷键](imgs/generate.png)](imgs/generate.png) |

## 核心功能

- **安全体检与数字取证（DFIR）**：纯静态风险扫描与告警，覆盖 CVE-2025-9491 空白参数填充隐藏、LOLBins 与 PowerShell/Base64 混淆、UNC/WebDAV 图标路径 NTLM 凭证泄露、图标/双后缀伪装、多路径源不一致以及尾部附加数据（Overlay 魔数识别、SHA-256 与安全导出）。
- **深层取证字段解码**：自动从 `TrackerDataBlock` 的 RFC 4122 UUIDv1 解出创建机 MAC 地址、精确 UTC 时间与时钟序列；解析 `0xbeef0004` 中的 MFT 文件参考号与 DOS 时间戳；补全 `CSIDL_*`、`WNNC_NET_*`、完整 `ConsoleDataBlock` 与常见 Windows Property Keys。
- **结构 ↔ 十六进制联动视图**：可折叠 Hex 面板按区块着色，点击树中字段自动滚动高亮对应字节，点击字节反向定位所属字段。
- **Jump Lists 与 `.url` 支持**：支持拖入 `.automaticDestinations-ms`（OLE CFB v3/v4 + `DestList` 访问次数/主机名/固定状态）与 `.customDestinations-ms` 解析内嵌 `.lnk`，并支持 `.url` 解析、审计与生成。
- **打通 Inspect ↔ Generate 工作流**：一键**载入到生成器**、一键**隐私脱敏另存**（清除 `Machine ID` / MAC 追踪块 / 卷序列号 / 时间戳与尾部载荷）；生成器支持**以管理员身份运行（`RunAsUser`）**、`%ENV%` 环境变量路径与图标、常用预设模板以及有效命令行实时预览。
- **可视化图标浏览器**：以缩略图网格浏览 `.exe`/`.dll` 中的全部图标组，查看 `.ico` 内所有分辨率帧，按帧导出 PNG，或一键回填生成器。
- **批量扫描、路径迁移与 Diff**：拖入目录递归扫描、导出 JSON / CSV / Markdown 报告、批量查找替换迁移路径（如 `D:\Tools` → `E:\Tools`）以及双文件结构对比。
- **跨平台生态与体验**：支持 Windows→本地路径映射（SMB / Wine / 外接盘，安全定位不执行）、旧编码自动候选预览、多标签与最近文件、界面中英实时切换；附带无头命令行工具 **`lnk-cli`**、零上传浏览器版 **`web/`**（C++20 WASM + JS）与 **`macos/QuickLookExtension/`** Finder 空格预览扩展。

## 下载安装

**[下载预览版](https://github.com/MMitsuha/LnkAssistant/actions/workflows/xmake.yml?query=branch%3Amain+is%3Asuccess)** · [查看已发布版本](https://github.com/MMitsuha/LnkAssistant/releases)

下载预览版时，先登录 GitHub，打开一次成功的 `main` 构建，在页面底部的 **Artifacts** 中选择对应平台。先解开 GitHub 的外层 ZIP，再按下表操作。预览包保留 14 天。正式发布后可以直接在 Releases 页面下载对应压缩包。

| 平台 | 安装和启动 |
| --- | --- |
| **Windows** · x86-64 | 完整解压 ZIP，保留同目录下的 DLL，运行 `LnkAssistant.exe`。如果提示缺少运行库，请安装 [Microsoft Visual C++ x64 运行库](https://learn.microsoft.com/zh-cn/cpp/windows/latest-supported-vc-redist)。 |
| **macOS** · Apple 芯片 | 解压后将应用移到“应用程序”。最低部署目标为 macOS 13，使用临时签名，未经 Apple 公证。 |
| **Linux** · x86-64 | 解压 `.tar.gz` 后运行 `./LnkAssistant/LnkAssistant`。需要较新的 Ubuntu 兼容系统、X11 或 XWayland 以及 XCB 依赖。 |

可下载同一次构建的 `package-checksums`，解压后按[校验说明](docs/development.md#verify-a-package)核对文件。

## 快速上手

### 检查快捷方式

把 `.lnk` 文件拖入 **Inspect**，或点击 **Open…**。也可以把文件路径作为应用的第一个启动参数。选中字段后，点击 **Copy value** 或按系统复制快捷键。

- **Target** 显示根据已保存信息还原的目标。文件移动后，Windows 实际找到的位置可能与这里不同。
- **Header** 显示标志位、文件属性、UTC 时间、快捷键、窗口模式和图标索引。
- **Target ID list** 和 **Link information** 展示路径组成、卷信息和网络共享。**Strings** 可单独核对工作目录、参数与图标路径。
- **Extra data** 展示常见扩展块中的环境变量路径、已知文件夹、跟踪信息和属性值。

旧文件出现中文乱码时，在 **Legacy encoding** 中尝试简体中文 GBK 或繁体中文 Big5。切换后会重新读取文件，Unicode 字段不受影响。读取上限默认 16 MiB，可在 **Read limit** 中选择 64 或 256 MiB。

### 创建截图中的示例

在 **Generate** 中填写下表。只有 **Target** 必填。点击 **Save shortcut…** 保存后，应用会自动回到 **Inspect**，可以直接核对刚写入的内容。

| 字段 | 示例值 |
| --- | --- |
| 目标程序 · Target | `C:\Windows\System32\notepad.exe` |
| 工作目录 · Working directory | `C:\Notes` |
| 参数 · Arguments | `"Weekly notes.txt"` |
| 描述 · Description | `Weekly notes` |
| 图标位置 · Icon location | `C:\Windows\System32\notepad.exe` |
| 快捷键 · Hotkey | <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>N</kbd> |

目标路径无需加引号。若要指向文件夹，勾选 **Target is a folder**。也支持相对于快捷方式所在目录的路径 `..\Report.pdf`，以及 UNC 共享路径 `\\server\share\Report.pdf`。

### 提取图标

点击 **Preview local icon…**，手动选择 ICO、EXE 或 DLL 文件。对于 EXE 和 DLL，索引 `0` 表示第一个图标组，`-101` 表示资源 ID 101。点击 **Export PNG…** 可按原始分辨率导出。程序只读取所选文件中的资源，不会运行它，也不会自动访问快捷方式里记录的图标路径。

## 重写内容

| 模块 | 主要变化 |
| --- | --- |
| 解析 | 将文件读取与界面分离，检查文件头、类标识符、偏移量和长度。支持常见目标 ID、网络共享、扩展块和属性存储。 |
| 生成 | 新增 Unicode 写入器，为常规本地绝对路径生成文件系统 ID 列表，支持相对路径和网络共享。保存后自动回读。 |
| 界面 | 用可折叠的分组视图展示结果，支持拖放、复制和旧编码切换。打开失败时清空上一个文件的结果。 |
| 兼容性 | 在 Windows 上双向验证应用与系统 Shell 读写的示例文件。三个平台均运行自动测试、打包和启动检查。 |

生成器创建新的快捷方式，不会从已有文件完整保留跟踪数据和属性存储，也不会查询目标文件的时间、大小或卷序列号。更多细节见[重写与格式支持说明](docs/rewrite.md)。

## 从源码构建

安装 C++20 编译器、Qt 6.8 和 Xmake，将下面的路径换成本机 Qt 套件目录。

```sh
xmake f -m release --qt=/path/to/Qt/6.8.3/macos
xmake build LnkAssistant
xmake run LnkAssistant
```

[开发、测试和发布指南](docs/development.md) · [反馈问题](https://github.com/MMitsuha/LnkAssistant/issues)
