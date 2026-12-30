# ZipLock · 批量压缩包加密

把 ZIP、RAR、7Z 文件或整个文件夹拖入窗口，批量设置新密码或更换已有密码。**默认保留原格式**，也可以手动选择「统一转 ZIP」。

**[下载 v1.3.0 免安装包（Windows x64）](https://github.com/Qaaaaar/ZipLock/releases/download/v1.3.0/ZipLock-v1.3.0-win64-portable.zip)** · [单独下载 EXE](https://github.com/Qaaaaar/ZipLock/releases/download/v1.3.0/ZipLock.exe) · [更新记录和校验值](https://github.com/Qaaaaar/ZipLock/releases/tag/v1.3.0)

适用于 Windows 10 / 11（64 位）。免安装包内含程序、使用说明和许可证，无需安装 Python。保留 RAR 格式需要安装 WinRAR，保留 7Z 格式需要安装 7-Zip 或 Bandizip。

> **保留原格式与保留原文件是两个选项。** 默认的「验证后替换」会在校验通过后覆盖原件。需要同时保留旧包和新包时，请选「另存到文件夹」。

![ZipLock 主窗口，左侧为文件队列和运行日志，右侧为加密设置](docs/ziplock.png)

## 快速开始

1. 解压免安装包，双击 `ZipLock.exe`。查看右上角的连接状态，需要切换时点击「压缩软件」。
2. 把文件或文件夹拖入窗口，也可以点击「添加文件」或「添加文件夹」。程序会扫描子文件夹并过滤重复路径。
3. 输入两次新密码。若要更换已有密码，勾选「允许处理已加密包」，在「源密码」中填写旧密码。
4. 选择「保留原格式」或「统一转 ZIP」，设置输出位置，点击「开始处理」。可在底部查看进度、取消任务，也可保存运行日志。

### 输出格式

| 输入 | 保留原格式（默认） | 写入原格式所需的软件 | 统一转 ZIP |
| --- | --- | --- | --- |
| `资料.zip` | `资料.zip` | Bandizip、7-Zip 或 WinRAR | `资料.zip` |
| `旅行.rar` | `旅行.rar` | WinRAR | `旅行.zip` |
| `照片.7z` | `照片.7z` | 7-Zip 或 Bandizip | `照片.zip` |

混合队列可一次处理三种格式。程序优先使用右上角选中的软件，若其无法写入目标格式，会从已检测或手动选择过的程序中寻找可用工具。若没有合适的软件，该文件会报错并保留原件，其他任务继续，不会自动转为 ZIP。

保留格式会重新创建压缩包，原来的压缩参数、注释、分卷方式等不保证保留。RAR 和 7Z 使用对应软件的原生加密，界面中的「ZIP 加密」只对 ZIP 输出生效。

### 选择压缩软件

| 软件 | 可选择的程序 | 注意事项 |
| --- | --- | --- |
| Bandizip | `bz.exe` | 选择 `Bandizip.exe` 也会查找同目录下的 `bz.exe` |
| 7-Zip | `7z.exe` 或 `7zz.exe` | 建议使用完整安装版。选中 `7zFM.exe` 时会查找同目录下的 `7z.exe` |
| WinRAR | `WinRAR.exe` | 处理 7Z 需要同目录下的 `7zxa.dll`。选择 `Rar.exe` 时会查找同目录下的 `WinRAR.exe` |

启动时优先读取环境变量 `ZIPLOCK_TOOL`，也兼容旧版 `ZIPLOCK_BZ`。未指定时，按 Bandizip、7-Zip、WinRAR 的顺序检查常见安装目录、注册表和 PATH。

手动选择仅对本次运行生效。若软件安装在自定义目录，可点击「压缩软件」→「浏览本机程序…」，或将 `ZIPLOCK_TOOL` 设为程序的完整路径。

### 换密码和保留原件

支持处理已知原密码的 ZIP、RAR 和 7Z，包括隐藏文件名的 RAR 和 7Z。每批使用同一个源密码，旧密码不同的文件请分批处理。未勾选「允许处理已加密包」时会跳过识别出的加密包。勾选后若源密码留空，程序会使用新密码尝试读取原件。

| 输出方式 | 保留原格式 | 统一转 ZIP |
| --- | --- | --- |
| 另存到文件夹 | 保留原件，在目标目录生成同格式加密包 | 保留原件，在目标目录生成加密 ZIP |
| 验证后替换（默认） | 校验后按原文件名原位替换 | ZIP 原位替换。RAR / 7Z 在原目录生成 ZIP，保存成功后移除原件 |

转换格式时，若原目录已有同名 ZIP，程序会使用 `旅行_加密1.zip`、`旅行_加密2.zip` 等名称。另存时默认也会避开重名文件，勾选「另存时覆盖同名文件」可覆盖其他输出目录中的同名文件。

### 加密与校验

- **ZipCrypto** 是 ZIP 默认选项，兼容较多旧版解压软件，加密强度较低。
- **AES-256** 适合需要更强加密的文件，请确认接收方的解压软件支持 WinZip AES。
- **仅存储，不二次压缩** 默认开启。图片和视频通常适合保留此选项，需要重新压缩时可取消勾选。

程序先测试源包，再解压并记录文件名、大小和 CRC32。对于 ZIP，会核对目录和加密标记并用新密码测试。对于新生成的 RAR 和 7Z，会核对格式签名，确认无密码时无法读取，再用新密码解压到独立目录，逐文件核对路径、大小和 CRC32。密码错误或校验失败时保留原件。

## 常见问题

- **拖放没有反应怎么办？** 任务进行时队列会锁定。请用普通权限启动 ZipLock，避免与资源管理器的权限级别不同。若源码版提示拖放组件加载失败，请在运行程序的 Python 环境中安装依赖。
- **WinRAR 没有解出 7Z 文件怎么办？** 检查源密码、文件完整性和 `7zxa.dll`。部分隐藏文件名的 7Z 即使密码错误也可能没有明确的错误码。未解出文件时 ZipLock 会保留原件，可切换到 7-Zip 重试。
- **源包校验失败怎么办？** 确认文件已下载完整，并用所选压缩软件和原密码单独测试源包。
- **新密码无法通过校验怎么办？** 不同软件对非 ASCII 密码的编码处理可能不同。可尝试使用英文字母、数字和半角符号设置新密码，源密码仍需按原样输入。
- **系统自带的解压工具打不开新包怎么办？** 可用较新版 Bandizip、7-Zip 或 WinRAR 打开加密 ZIP。

## 命令行

可将示例中的 `ZipLock.exe` 换成 `python ziplock.py`。示例使用另存模式，保留原件。命令行参数可能出现在进程列表或命令历史中，请勿把真实密码保存在共享脚本中。

```bat
ZipLock.exe --cli --path "D:\资料" --password "NewPassword" --format original --mode copy --output "D:\加密输出" --report "log.txt"
ZipLock.exe --cli --path "D:\资料" --password "NewPassword" --format zip --enc aes --mode copy --output "D:\加密输出"
ZipLock.exe --cli --tool "C:\Program Files\7-Zip\7z.exe" --path "D:\资料\旅行.rar" "D:\资料\照片.7z" --allow-encrypted --source-password "OldPassword" --password "NewPassword" --mode copy --output "D:\加密输出"
```

| 参数 | 用途 |
| --- | --- |
| `--path` | 一个或多个文件、文件夹 |
| `--password` | 新密码，必填 |
| `--allow-encrypted`、`--source-password` | 允许处理已加密包并指定原密码 |
| `--format` | `original`（默认，保留原格式）或 `zip`（统一转 ZIP）。旧脚本如需沿用 v1.2.0 的行为，请显式指定 `--format zip` |
| `--enc` | ZIP 输出使用 `zipcrypto`（默认）或 `aes` |
| `--mode` | `replace`（默认，验证后替换）或 `copy`（另存） |
| `--output` | 另存目录，省略时使用源文件旁的 `ZipLock加密输出` 文件夹 |
| `--tool` | 压缩程序路径，兼容旧参数 `--bz` |
| `--report` | 写入运行日志和处理结果的文本文件 |

## 从源码运行、测试和构建

使用 Python 3.10 或更高版本。主程序位于 `ziplock.py`，界面组件位于 `ziplock_ui.py`，压缩软件适配位于 `archivers.py`。

```bat
python -m pip install -r requirements.txt
python ziplock.py
```

在 Windows 桌面环境运行测试，部分测试会调用本机已安装的压缩软件。

```bat
python -m unittest -v
```

运行 `build.bat` 生成 `dist\ZipLock.exe`，也可以安装依赖后手动构建。

```bat
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name ZipLock ziplock.py
```

## 许可证

[MIT](LICENSE) © 2026 Qaaaaar
