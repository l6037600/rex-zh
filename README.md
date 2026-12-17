# rex-zh

[Rex](https://rex.superlogical.com/) Windows 客户端简体中文汉化插件。通过代理 `DWrite.dll` 在运行期汉化界面，不修改客户端原文件（官方 `rexapp.exe`，0.1.1-preview.54 之前为 `rex.exe`），也不重启服务端（官方 `rex.exe`，旧版为 `rex-server.exe`）。

## 使用

前往 [Releases](https://github.com/l6037600/rex-zh/releases) 下载 `rex-zh-v1.0.0-win64.zip` 解压后：

- **汉化**：双击 `一键汉化Rex.cmd`（自动定位 Rex 目录、放入 `DWrite.dll` 并仅重启客户端）
- **还原英文**：双击 `一键还原英文Rex.cmd`（或直接删除 Rex 目录中的 `DWrite.dll`）

命令行用法：

```powershell
.\rex-zh.ps1                 # 安装/更新汉化并重启客户端
.\rex-zh.ps1 -Uninstall      # 卸载还原英文版
.\rex-zh.ps1 -Status         # 查看安装与进程状态
.\rex-zh.ps1 -RexDir "路径"   # 手动指定 Rex 目录
.\rex-zh.ps1 -Build          # 修改 catalog\zh-CN.json 后重新编译并部署
```

## 可选配置

- **临时切换回英文**：设置环境变量 `REX_ZH_DISABLE=1`
- **自定义词条**：新建 `%LOCALAPPDATA%\Superlogical\Rex\rex-zh.custom.json`（`{"English": "中文"}`），重启客户端生效
- **排查漏翻**：运行 `.\rex-zh.ps1 -Audit`，未命中词条会写入 `%TEMP%\rex-zh-audit.log`

## 从源码构建

需要 Windows x64、Visual Studio 2022 Build Tools（C++ x64）与 Python 3。

```powershell
git clone https://github.com/l6037600/rex-zh.git
cd rex-zh
.\src\build.ps1
.\rex-zh.ps1
```

## License

[MIT](LICENSE)
