"""Windows 压缩软件的发现、命令行参数和返回值。"""
import os
from pathlib import Path
import shutil

BANDIZIP = "Bandizip"
SEVENZIP = "7-Zip"
WINRAR = "WinRAR"
TOOLS = {BANDIZIP: ("bz.exe",), SEVENZIP: ("7z.exe", "7zz.exe"), WINRAR: ("WinRAR.exe",)}
# 选择图形主程序或 RAR 控制台程序时，定位同目录下能完成全部操作的程序。
SIBLINGS = {"bandizip.exe": "bz.exe", "7zfm.exe": "7z.exe", "7zg.exe": "7z.exe",
            "rar.exe": "WinRAR.exe", "unrar.exe": "WinRAR.exe"}


def tool_name(path):
    filename = Path(path).name.lower()
    for name, executables in TOOLS.items():
        if filename in (exe.lower() for exe in executables):
            return name
    raise ValueError("请选择 bz.exe、7z.exe、7zz.exe 或 WinRAR.exe")


def resolve_tool(path):
    path = os.path.expandvars(str(path).strip('"'))
    if not os.path.dirname(path):
        path = shutil.which(path) or path
    candidate = Path(path)
    sibling = SIBLINGS.get(candidate.name.lower())
    if sibling:
        candidate = candidate.with_name(sibling)
    tool_name(candidate)
    if not candidate.is_file():
        raise ValueError(f"未找到压缩程序：{candidate}")
    return str(candidate.absolute())


def _registered_paths():
    if os.name != "nt":
        return
    import winreg

    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for subkey, value in ((r"7-Zip", "Path"), (r"7-Zip", "Path64"),
                              (r"Microsoft\Windows\CurrentVersion\App Paths\WinRAR.exe", ""),
                              (r"Microsoft\Windows\CurrentVersion\App Paths\Bandizip.exe", "")):
            try:
                with winreg.OpenKey(hive, "Software\\" + subkey) as key:
                    path = winreg.QueryValueEx(key, value)[0]
                    if path:
                        yield os.path.join(path, "7z.exe") if value else path
            except OSError:
                continue


def discover_tools():
    """按优先级返回可用程序，保留原 ZIPLOCK_BZ 配置。"""
    results = {}

    def add(path):
        if path:
            try:
                resolved = resolve_tool(path)
            except (ValueError, OSError):
                return
            results.setdefault(os.path.normcase(resolved), resolved)

    for var in ("ZIPLOCK_TOOL", "ZIPLOCK_BZ"):
        add(os.environ.get(var))
    registered = list(_registered_paths())
    for name, executables in TOOLS.items():
        for root in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            if os.environ.get(root):
                add(os.path.join(os.environ[root], name, executables[0]))
        for path in registered:
            if name.lower() in path.lower() or Path(path).name.lower() == executables[0].lower():
                add(path)
        for exe in executables:
            add(shutil.which(exe))
    return list(results.values())


def _winrar_options(pwd, encrypt_headers=False):
    # WinRAR 会截断超长密码，不能让任务在密码被改动后报告成功。
    if len(pwd.encode("utf-16-le")) // 2 > 127:
        raise ValueError("WinRAR 密码最长为 127 个字符，请缩短密码或切换压缩软件")
    switch = "-hp" if encrypt_headers else "-p"
    return ["-cfg-", "-ibck", "-inul", "-y", switch + (pwd or "-")]


def read_command(tool, src, pwd, destination=None):
    """测试和解压使用相同的密码参数，不经 shell 拼接。"""
    kind = tool_name(tool)
    op = "x" if destination else "t"
    if kind == WINRAR:
        cmd = [tool, op, *_winrar_options(pwd)]
        if destination:
            return [*cmd, "-o+", src, os.path.join(destination, "")]
        return [*cmd, src]
    if kind == SEVENZIP:
        cmd = [tool, op, "-y", "-sccUTF-8", "-bsp0"]
        if pwd:
            cmd.append("-p" + pwd)
        if destination:
            cmd.append("-o" + destination)
        return [*cmd, "--", src]
    cmd = [tool, op, "-y"]
    if destination:
        cmd.append("-o:" + destination)
    # 只加密内容的 7Z 在 bz 测试时需要显式空密码才能可靠返回密码状态。
    if pwd or (not destination and src.lower().endswith(".7z")):
        cmd.append("-p:" + pwd)
    return [*cmd, src]


def read_error(tool, rc, output, testing=True):
    """返回空字符串、password 或 failed。任何非零退出码都不算成功。"""
    kind = tool_name(tool)
    if kind == WINRAR:
        if rc == 11:
            return "password"
        return "failed" if rc else ""
    if rc:
        if kind == BANDIZIP and rc in (14, 15):
            return "password"
        lower = output.lower()
        if any(s in lower for s in ("invalid password", "password required", "password is needed",
                                    "wrong password", "enter password", "encrypted archive")):
            return "password"
        return "failed"
    if kind == BANDIZIP:
        if (testing and "All OK" not in output) or "error - crc error" in output.lower():
            return "failed"
    return ""


def zip_command(tool, target, pwd, store_only):
    """在独立解压目录中打包全部文件，目标 ZIP 位于该目录之外。"""
    level = "0" if store_only else "5"
    if tool_name(tool) == WINRAR:
        return [tool, "a", *_winrar_options(pwd), "-afzip", "-mezl", "-r", "-ed",
                "-m" + level, target, "*"]
    return [tool, "a", "-tzip", "-mx=" + level, "-mem=ZipCrypto", "-mcu=on",
            "-p" + pwd, "-y", "-bsp0", "--", target, "*"]


NATIVE_WRITERS = {".rar": (WINRAR,), ".7z": (SEVENZIP, BANDIZIP)}


def native_writer(ext, preferred, tools):
    """优先使用选中的程序，读取能力不代表可以写出该格式。"""
    compatible = NATIVE_WRITERS[ext]
    for path in (preferred, *tools):
        if path and tool_name(path) in compatible:
            return path
    required = " 或 ".join(compatible)
    raise ValueError(f"保留 {ext[1:].upper()} 格式需要 {required}，请安装或在「压缩软件」中指定程序")


def native_command(tool, target, pwd, store_only):
    """用对应的原生格式打包，工作目录必须是本次解压目录。"""
    kind = tool_name(tool)
    ext = os.path.splitext(target)[1].lower()
    if kind not in NATIVE_WRITERS.get(ext, ()):
        raise ValueError(f"{kind} 无法创建 {ext} 压缩包")
    if not pwd:
        raise ValueError("新密码不能为空")
    level = "0" if store_only else "5"
    if kind == WINRAR:
        return [tool, "a", *_winrar_options(pwd, encrypt_headers=True),
                "-afrar", "-r", "-m" + level, target, "*"]
    if kind == SEVENZIP:
        return [tool, "a", "-t7z", "-mhe=on", "-mx=" + level, "-p" + pwd,
                "-y", "-bsp0", "--", target, "*"]
    return [tool, "c", "-fmt:7z", "-y", "-r", "-l:" + level, "-p:" + pwd, target, "*"]
