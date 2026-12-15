# rex-zh — Rex Windows 客户端零侵入简体中文汉化插件

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build](https://github.com/l6037600/rex-zh/actions/workflows/build.yml/badge.svg)](https://github.com/l6037600/rex-zh/actions/workflows/build.yml)

为 [Rex](https://rex.superlogical.com/) Windows 桌面客户端打造的**零侵入、零污染、可插拔、跨版本自适应**运行期简体中文汉化插件与一键管理脚本。

> **核心承诺**：绝不修改 `rex.exe` 本体（保留官方数字签名），绝不触碰 `rex-server.exe` 服务端（所有终端会话零中断），不写注册表、不留后台常驻进程；放进 1 个 `DWrite.dll` 即启用汉化，删除该文件即秒回纯英文原版。

---

## 特性一览

- **0 侵入 & 0 污染**：不改动 `rex.exe`、`rex.com`、`rex-server.exe`、`config.ini` 与 `init.lua`，安装目录仅放置单个自包含代理文件 `DWrite.dll`（静态链接 `/MT`，仅依赖 `KERNEL32.dll`，唯一导出 `DWriteCreateFactory @1`）。
- **跨版本自适应**：零硬编码文件偏移。在首次进入 GUI/托盘时（CLI 子命令零开销），运行期扫描 Odin 嵌入的 `Source_Code_Location`、`.pdata` 与调用图动态定位 UI 文本管线，Rex 更新后仍可自动适配。
- **全面覆盖无死角**（内置 **2020 条精确词条 + 343 条动态模板**）：
  - 全部 10 个设置页、33 个分组、148 项设置名/描述/下拉枚举选项
  - 主菜单、标签页/窗格右键菜单、工具栏与窗格悬停气泡提示（含快捷键气泡宽度精确测算）
  - 命令面板全部动作与分组、关于窗口（含中文日期 `YYYY年M月D日`）、撰写输入、配对设备、主题编辑器、新手引导、文件上传、查找栏、复制模式、确认弹窗与错误提示
  - 原生 Win32 托盘菜单与提示（`AppendMenuW` / `InsertMenuItemW` / `Shell_NotifyIconW`）、窗口标题、弹窗、文件选择器以及 Windows 系统 Toast 通知 XML
- **排版前翻译，不截断不溢出**：在布局测量前完成文本替换，按钮、气泡、下拉框与设置卡片均按中文实际像素宽度自适应排版。
- **中英双语搜索**：设置页与命令面板同时支持输入**中文**（如 `字体`、`透明`、`拆分`）或**英文**（如 `font`、`opacity`、`split`）进行检索。
- **严格隔离终端与用户输入**：显式排除 `terminal_draw`、`draw_row_text` 与 `Input` 绘制回调，绝不误翻终端 PTY 输出、代码、会话名或正在输入的内容。
- **一键自动定位 & 仅重启客户端**：自动从运行进程、登录自启注册表、开始菜单快捷方式、`PATH` 及常见目录定位 Rex，重启时仅关闭/拉起客户端，服务端与已开会话完全不断。

---

## 快速使用

### 方式一：直接下载 Release（推荐）

前往 [Releases](https://github.com/l6037600/rex-zh/releases) 下载 `rex-zh-win64.zip`，解压后：

- **一键汉化**：双击 `一键汉化Rex.cmd`（或运行 `.\rex-zh.ps1`）
- **一键卸载还原英文**：双击 `一键还原英文Rex.cmd`（或运行 `.\rex-zh.ps1 -Uninstall`）

### 方式二：命令行管理

```powershell
# 自动定位 Rex，一键部署/更新汉化并仅重启客户端（不动服务端）
.\rex-zh.ps1

# 一键移除 DWrite.dll，还原纯英文原版并重启客户端
.\rex-zh.ps1 -Uninstall

# 查看 Rex 路径、官方签名、插件加载状态与客户端/服务端 PID
.\rex-zh.ps1 -Status

# 手动指定 Rex 安装目录
.\rex-zh.ps1 -RexDir "C:\Path\To\Rex"

# 修改 catalog\zh-CN.json 后重新编译并部署（需本机安装 MSVC Build Tools 与 Python 3）
.\rex-zh.ps1 -Build

# 审计模式：将尚未汉化的 UI 文本记录到 %TEMP%\rex-zh-audit.log（便于后续版本补全词库）
.\rex-zh.ps1 -Audit
```

### 临时禁用与自定义词条

- **临时切换回英文（无需卸载）**：设置环境变量 `REX_ZH_DISABLE=1` 后启动 Rex。
- **自定义词条覆盖（无需重编译）**：按需创建 `%LOCALAPPDATA%\Superlogical\Rex\rex-zh.custom.json`，内容为标准 JSON 映射，重启客户端即生效：
  ```json
  {
    "Command Palette": "指令面板",
    "Boomer Mode": "复古滚动条"
  }
  ```

---

## 工作原理（为什么选择 `DWrite.dll`？）

1. **为什么是运行期 Proxy DLL**：`rex.exe` 是原生 Odin + D3D11 + DirectWrite 客户端，没有内置语言包机制。静态改写可执行文件会破坏数字签名并在更新后失效；外部进程注入无法覆盖开始菜单/开机自启/任务栏直接启动。Windows 非 `KnownDLLs` 代理加载可在零修改 `rex.exe`、零注册表改动、零常驻后台的前提下，对所有启动入口原生生效。
2. **为什么偏偏是 `DWrite.dll`**：在 `rex.exe` 全部静态导入的非 `KnownDLLs` 系统库中，`C:\Windows\System32\DWrite.dll` **全库仅导出 1 个函数**（`DWriteCreateFactory @1`），不存在隐藏序号转发风险，也不与显卡驱动/录屏 Hook（`d3d11`/`dxgi`）冲突；同时 `rex.com` 命令行包装器不导入 `DWrite.dll`，CLI 子命令零开销。
3. **运行期拦截链路**：
   - `DllMain` 内仅执行 `< 0.05 ms` 的轻量 Win32 IAT 接管（遵循 Loader Lock 规范）。
   - 首次触发 `DWriteCreateFactory` / `CreateWindowExW` / `Shell_NotifyIconW` 时惰性初始化：扫描内存 PE 的 Odin `Source_Code_Location` + `.pdata` + 调用图，动态挂载 `ui_build_box_from_string`、`draw_fancy_layout`、`draw_text`、`draw_measure_text`、`draw_truncate_text`、`ui_match_runs`、`settings_match` 共 7 处近址跳板 Hook。
   - `DWriteCreateFactory` 透明转发至 `%SystemRoot%\System32\DWrite.dll`。

---

## 从源码自行构建

环境要求：Windows 10/11 x64、Visual Studio 2022 Build Tools（C++ x64 工具集）、Python 3.10+。

```powershell
git clone https://github.com/l6037600/rex-zh.git
cd rex-zh
.\src\build.ps1      # 从 catalog\zh-CN.json 生成词库并编译 dist\DWrite.dll
.\rex-zh.ps1         # 一键部署并重启 Rex 客户端
```

也可以直接查看仓库内的 [GitHub Actions 工作流](.github/workflows/build.yml) 获取由官方 `windows-latest` runner 自动构建的二进制产物。

---

## 目录结构

```text
rex-zh/
├── rex-zh.ps1                 # 一键自动定位/安装/卸载/状态/构建/审计脚本
├── 一键汉化Rex.cmd            # 双击安装入口
├── 一键还原英文Rex.cmd        # 双击卸载还原入口
├── catalog/
│   └── zh-CN.json             # 简体中文词典与动态匹配模板（欢迎 PR 补充/润色）
├── dist/
│   └── DWrite.dll             # 预编译 x64 代理插件（仅依赖 KERNEL32.dll）
└── src/
    ├── build.ps1              # MSVC 零依赖静态编译脚本
    ├── gen_catalog.py         # 词典编译为 UTF-8 字节字面量头文件
    ├── dllmain.cpp            # DWrite 转发、Win32 IAT Hook 与 Odin UI Hook
    ├── dwrite.def             # 单一导出定义 (DWriteCreateFactory @1)
    ├── resolver.h             # 跨版本 Odin 符号与调用图动态解析器
    ├── translator.h/.cpp      # 无锁精确表、Slab 缓存池、动态模板与双语辅助
    ├── hook.h                 # 近址 x64 跳板与 IAT 补丁器
    └── hde64.h                # 轻量 x86-64 指令长度解码器
```

## 免责声明与许可

- 本项目为第三方开源社区本地化工具，与 Superlogical, Inc. 无官方隶属关系。
- 本项目仅在客户端运行期内存中进行界面文字本地化，不修改官方程序文件、不绕过任何权限或付费限制、不收集或上传任何用户数据。
- 基于 [MIT License](LICENSE) 开源。
