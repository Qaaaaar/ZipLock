# ZipLock · 批量压缩包加密

把 ZIP、RAR、7Z 文件或整个文件夹拖入窗口，批量设置新密码或更换已有密码。**输出统一为加密 ZIP**，支持 Bandizip、7-Zip 和 WinRAR。

**[下载 v1.2.0 免安装包（Windows x64）](https://github.com/Qaaaaar/ZipLock/releases/download/v1.2.0/ZipLock-v1.2.0-win64-portable.zip)** · [单独下载 EXE](https://github.com/Qaaaaar/ZipLock/releases/download/v1.2.0/ZipLock.exe) · [更新记录和校验值](https://github.com/Qaaaaar/ZipLock/releases/tag/v1.2.0)

适用于 Windows 10 / 11（64 位）。免安装包内含程序、使用说明和许可证，无需安装 Python。请在电脑上安装下方任意一款压缩软件。

> **首次使用建议选择「另存到文件夹」。** 默认的「验证后替换」会在新 ZIP 校验并保存成功后移除原来的 RAR 或 7Z 文件。

![ZipLock 主窗口，左侧为文件队列和运行日志，右侧为加密设置](docs/ziplock.png)

## 快速开始

1. 解压免安装包，双击 `ZipLock.exe`。查看右上角的连接状态，需要切换时点击「压缩软件」。
2. 把文件或文件夹拖入窗口，也可以点击「添加文件」或「添加文件夹」。程序会扫描子文件夹并过滤重复路径。
3. 输入两次新密码。若要更换已有密码，勾选「允许处理已加密包」，在「源密码」中填写旧密码。
4. 选择加密方式和输出位置，点击「开始处理」。可在底部查看进度、取消任务，也可保存运行日志。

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

| 输出方式 | 输入 `旅行.zip` | 输入 `旅行.rar` 或 `旅行.7z` |
| --- | --- | --- |
| 另存到文件夹 | 保留原件，在目标目录生成加密 ZIP | 保留原件，在目标目录生成 `旅行.zip` |
| 验证后替换（默认） | 校验通过后原位替换 | 在原目录生成 `旅行.zip`，保存成功后移除原件 |

转换格式时，若原目录已有同名 ZIP，程序会使用 `旅行_加密1.zip`、`旅行_加密2.zip` 等名称。另存时默认也会避开重名文件，勾选「另存时覆盖同名文件」可覆盖其他输出目录中的同名文件。

### 加密与校验

- **ZipCrypto** 是默认选项，兼容较多旧版解压软件，加密强度较低。
- **AES-256** 适合需要更强加密的文件，请确认接收方的解压软件支持 WinZip AES。
- **仅存储，不二次压缩** 默认开启。图片和视频通常适合保留此选项，需要 Deflate 压缩时可取消勾选。

程序先调用所选软件测试源包，再解压并记录文件名、大小和 CRC32。对于 ZIP，还会对照源包目录核对文件，按格式处理省略 CRC 的 AES 条目。输出前会检查新包的文件清单、加密标记，并使用新密码完整测试。密码错误或校验失败时保留原件。

## 常见问题

- **拖放没有反应怎么办？** 任务进行时队列会锁定。请用普通权限启动 ZipLock，避免与资源管理器的权限级别不同。若源码版提示拖放组件加载失败，请在运行程序的 Python 环境中安装依赖。
- **WinRAR 没有解出 7Z 文件怎么办？** 检查源密码、文件完整性和 `7zxa.dll`。部分隐藏文件名的 7Z 即使密码错误也可能没有明确的错误码。未解出文件时 ZipLock 会保留原件，可切换到 7-Zip 重试。
- **源包校验失败怎么办？** 确认文件已下载完整，并用所选压缩软件和原密码单独测试源包。
- **新密码无法通过校验怎么办？** 不同软件对非 ASCII 密码的编码处理可能不同。可尝试使用英文字母、数字和半角符号设置新密码，源密码仍需按原样输入。
- **系统自带的解压工具打不开新包怎么办？** 可用较新版 Bandizip、7-Zip 或 WinRAR 打开加密 ZIP。

## 命令行

可将示例中的 `ZipLock.exe` 换成 `python ziplock.py`。示例使用另存模式，保留原件。命令行参数可能出现在进程列表或命令历史中，请勿把真实密码保存在共享脚本中。

```bat
ZipLock.exe --cli --path "D:\资料" --password "NewPassword" --enc aes --mode copy --output "D:\加密输出" --report "log.txt"
ZipLock.exe --cli --tool "C:\Program Files\7-Zip\7z.exe" --path "D:\资料\旅行.rar" "D:\资料\照片.7z" --allow-encrypted --source-password "OldPassword" --password "NewPassword" --mode copy --output "D:\加密输出"
```

| 参数 | 用途 |
| --- | --- |
| `--path` | 一个或多个文件、文件夹 |
| `--password` | 新密码，必填 |
| `--allow-encrypted`、`--source-password` | 允许处理已加密包并指定原密码 |
| `--enc` | `zipcrypto`（默认）或 `aes` |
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
