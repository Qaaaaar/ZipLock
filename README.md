# ZipLock · 批量解压加密码重压工具

一个面向 Windows 的图形化小工具：把一批压缩包**解压 → 逐文件校验 → 添加密码重新压缩 → 校验 → 替换原件或另存**。

它把「给压缩包批量加密码」这件重复劳动固化成一条可复核的流水线：**只有在新压缩包通过完整密码解密与 CRC 校验之后，才会动原文件**；任何一步失败，原件都保持原样。

## 功能介绍

- **批量导入**：从资源管理器拖入多个文件和文件夹，也可点击按钮选择。自动扫描子文件夹、过滤重复路径，支持 `.zip` / `.rar` / `.7z`
- **密码设置**：密码输入 + 确认 + 显示/隐藏切换；密码不写死在程序里
- **两种加密方式**
  - `ZipCrypto`：传统 ZIP 加密，Bandizip / WinRAR / 7-Zip / 各类手机解压软件普遍兼容，安全性较弱
  - `AES-256`：WinZip AES 强加密，需 Bandizip / 7-Zip / WinRAR 等较新的软件打开
- **原文件处理**：「验证后替换原文件」或「另存到指定文件夹（保留原件，重名自动加 `_加密`）」
- **更换密码**：可勾选「允许处理已加密包」并填写源密码，把旧密码换成新密码
- **完整校验链**
  1. 解压前先做源包完整性测试，跳过损坏或未下载完成的半截文件
  2. 解压后逐文件核对名称、大小、CRC32
  3. 新包核对条目与加密标志，用正确密码完整解密校验
  4. 首个成功包额外做一次错误密码反例校验
- **速度与体积**：默认「仅存储不二次压缩」，图片/视频等已压缩内容处理最快、体积基本不变；也可切换为 Deflate 压缩
- **使用体验**：后台线程处理不卡界面、进度条、随时取消、带时间戳的运行日志（可保存为 txt）；路径含中文、空格、特殊符号均可正常处理

## 运行环境

- Windows 10 / 11（64 位）
- **Bandizip**（需要其中的命令行程序 `bz.exe`，用于解压 zip/rar/7z 及生成 ZipCrypto 加密包）
  - 默认自动查找 `C:\Program Files\Bandizip\bz.exe`、`C:\Program Files (x86)\Bandizip\bz.exe` 与 PATH
  - 装在其他位置时，可在界面右上角点「设置 bz.exe」手动指定，或设置环境变量 `ZIPLOCK_BZ`
- Python 3.10+（仅运行源码或自行构建时需要，`pyzipper` 用于 AES-256 打包，`tkinterdnd2` 用于窗口拖放）

## 使用方式

### 直接运行打包版

下载/构建 `dist\ZipLock.exe`，双击打开：

1. 把压缩包或文件夹拖到窗口中，松开鼠标加入队列。还可以点击空白拖放区、「添加文件」或「添加文件夹」
2. 在右侧输入两次压缩密码（可勾选「显示密码」确认）
3. 选择加密方式与「验证后替换」/「另存到文件夹」
4. 点击「开始处理」，观察文件列表状态与日志

### 运行源码

```bat
python -m pip install -r requirements.txt
python ziplock.py
```

### 命令行模式（适合批处理）

```bat
python ziplock.py --cli --path "D:\Downloads\批量压缩包" --password 你的密码 --enc zipcrypto --mode replace --report log.txt
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--path` | 一个或多个文件/文件夹 |
| `--password` | 新压缩密码 |
| `--enc` | `zipcrypto`（默认）或 `aes` |
| `--mode` | `replace`（验证后替换原件）或 `copy`（另存） |
| `--output` | `copy` 模式下的输出目录 |
| `--bz` | 指定 `bz.exe` 路径 |
| `--allow-encrypted` / `--source-password` | 处理已加密包并更换密码 |
| `--report` | 将处理结果写入日志文件 |

## 构建步骤

方式一：直接执行构建脚本（需先把 Python 加入 PATH）：

```bat
build.bat
```

方式二：手动执行：

```bat
python -m pip install -r requirements.txt
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name ZipLock ziplock.py
```

构建产物位于 `dist\ZipLock.exe`（单文件，约 17 MB，无需安装 Python 即可运行）。

## 目录结构

```
ZipLock/
├── ziplock.py        # 界面逻辑、核心处理与 CLI
├── ziplock_ui.py     # 界面主题与拖放提示
├── test_gui.py       # Windows 界面测试（python -m unittest -v test_gui）
├── requirements.txt  # Python 依赖
├── build.bat         # Windows 一键构建脚本
└── LICENSE           # MIT 许可证
```

## 常见问题

- **无法拖入文件**：处理期间队列锁定，任务结束后可继续添加。请用普通权限启动 ZipLock。若日志提示拖放组件加载失败，源码版请在运行程序的 Python 环境中执行 `python -m pip install -r requirements.txt`，打包版请重新构建或使用新版 EXE。
- **提示未找到 Bandizip**：安装 Bandizip 后点「设置 bz.exe」，或在环境变量 `ZIPLOCK_BZ` 中填写 `bz.exe` 的完整路径。
- **某个文件报「源包校验失败」**：多半是文件尚未下载完成或已损坏，等下载完成后重新加入即可；程序不会破坏该文件。
- **加密后的包用系统自带解压工具打不开**：Windows 资源管理器不支持带密码的 ZIP，请使用 Bandizip / 7-Zip / WinRAR 解压。
- **想给已经加密的包换密码**：勾选「允许处理已加密包」，并在「源密码」中填写旧密码。

## 许可证

[MIT](LICENSE) © 2026 Qaaaaar
