# -*- coding: utf-8 -*-
"""
ZipLock — 批量解压、添加密码、重新压缩工具

流程：解压源压缩包 -> 逐文件核对(名称/大小/CRC32) -> 用密码重新压缩
      -> 新包结构校验 + 密码完整性校验 -> 替换原文件 / 另存到指定目录
支持 ZIP / RAR / 7Z，默认保留原格式，也可统一输出加密 ZIP。
"""
import os
import sys
import time
import zlib
import uuid
import queue
import shutil
import zipfile
import threading
import subprocess
from dataclasses import dataclass
from archivers import (BANDIZIP, WINRAR, discover_tools, native_command, native_writer,
                       read_command, read_error, resolve_tool, tool_name, zip_command)

try:
    import pyzipper
except ImportError:
    pyzipper = None

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except ImportError:
    tk = None
else:
    from ziplock_ui import BG, BLUE, GREEN, INK, LINE, MUTED, RED, TINT, WHITE, DropArea, Theme

APP_NAME = "ZipLock"
VERSION = "1.3.0"
APP_TITLE = f"ZipLock v{VERSION} · 批量压缩包加密"
SUPPORTED_EXT = (".zip", ".rar", ".7z")
CHUNK = 8 * 1024 * 1024
CMD_LIMIT = 22000  # Windows 命令行长度保护，超出则分批追加


# ---------------------------------------------------------------- 基础工具

def find_bandizip():
    return next((p for p in discover_tools() if tool_name(p) == BANDIZIP), "")


def decode_out(raw):
    for enc in ("utf-8", "gbk", "mbcs"):
        try:
            return raw.decode(enc)
        except Exception:
            pass
    return raw.decode("utf-8", "replace")


def run_cmd(cmd, cwd=None, timeout=7200):
    """执行命令，禁止交互式输入和弹出控制台。"""
    try:
        p = subprocess.run(
            cmd, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    except subprocess.TimeoutExpired:
        # TimeoutExpired 的默认消息会包含完整命令行（包括密码）。
        raise TimeoutError("压缩软件操作超时") from None
    return p.returncode, decode_out(p.stdout)


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def crc32_file(path):
    c = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            c = zlib.crc32(b, c)
    return c & 0xFFFFFFFF


def zip_extra(extra, field_id):
    """按字段长度查找 ZIP 扩展信息。不同压缩软件的字段顺序不同。"""
    offset = 0
    while offset + 4 <= len(extra):
        size = int.from_bytes(extra[offset + 2:offset + 4], "little")
        end = offset + 4 + size
        if end > len(extra):
            raise ValueError("ZIP 扩展字段不完整")
        if int.from_bytes(extra[offset:offset + 2], "little") == field_id:
            return extra[offset + 4:end]
        offset = end
    return b""


def zip_entry_name(info):
    """旧版 zipfile 不读取 Bandizip、WinRAR 写入的 Unicode Path 字段。"""
    if sys.version_info < (3, 13) and not (info.flag_bits & 0x800):
        data = zip_extra(info.extra, 0x7075)
        if len(data) > 5 and data[0] == 1:
            if zlib.crc32(info.orig_filename.encode("cp437")) == int.from_bytes(data[1:5], "little"):
                return data[5:].decode("utf-8")
    return info.filename


def list_zip_entries(path):
    with zipfile.ZipFile(path) as z:
        return [(zip_entry_name(i), i.file_size, i.CRC, i.flag_bits, i.extra) for i in z.infolist()]


def cleanup_dir(d):
    """尽力清理临时目录，逐文件删除，失败不抛出。"""
    try:
        if not os.path.isdir(d):
            return
        for root, _, fns in os.walk(d, topdown=False):
            for fn in fns:
                try:
                    os.remove(os.path.join(root, fn))
                except Exception:
                    pass
        for root, _, _ in os.walk(d, topdown=False):
            try:
                os.rmdir(root)
            except Exception:
                pass
    except Exception:
        pass


class Cancelled(Exception):
    pass


@dataclass
class JobOptions:
    password: str
    enc_mode: str = "zipcrypto"          # zipcrypto | aes
    replace_original: bool = True
    output_dir: str = ""
    store_only: bool = True              # 仅存储，关闭时使用目标格式的压缩算法
    allow_encrypted_source: bool = False
    source_password: str = ""
    overwrite_existing: bool = False
    tool_path: str = ""
    verify_wrong_password: bool = True   # 首个成功包做错误密码反例校验
    bz_path: str = ""                   # 兼容旧版 JobOptions(bz_path=...)
    output_format: str = "original"      # original | zip
    available_tools: tuple = ()

    def __post_init__(self):
        if not self.tool_path:
            self.tool_path = self.bz_path
        if self.output_format not in ("original", "zip"):
            raise ValueError("不支持的输出格式")

    def target_ext(self, src):
        return ".zip" if self.output_format == "zip" else os.path.splitext(src)[1].lower()


# ---------------------------------------------------------------- 核心处理

def check_source(tool, src, pwd, allow_encrypted):
    """测试源包。返回 None 表示可继续，否则返回队列状态和说明。"""
    rc, out = run_cmd(read_command(tool, src, pwd))
    error = read_error(tool, rc, out)
    if error == "password":
        if not allow_encrypted:
            return "skip", "源包已加密，请勾选“允许处理已加密包”并填写源密码"
        return "error", "源密码错误或缺失，请检查源密码"
    if error:
        if tool_name(tool) == WINRAR and src.lower().endswith(".7z"):
            if rc == 6:
                return "error", "WinRAR 无法打开 7Z，请检查文件和 WinRAR 目录下的 7zxa.dll"
            if rc == 3 and not allow_encrypted:
                return "skip", "7Z 可能已加密或校验失败，请检查源密码和文件完整性"
        return "error", f"{tool_name(tool)} 源包校验失败（代码 {rc}），请检查文件完整性和源密码"
    return None


def extract_archive(tool, src, ex_dir, pwd, log):
    """解压到 ex_dir，返回 True/False 及错误说明。"""
    os.makedirs(ex_dir, exist_ok=True)
    if tool:
        rc, out = run_cmd(read_command(tool, src, pwd, ex_dir))
        error = read_error(tool, rc, out, testing=False)
        if error == "password":
            return False, "解压失败，请检查源密码"
        if error:
            return False, f"{tool_name(tool)} 解压失败（代码 {rc}），请检查压缩包、源密码和磁盘空间"
        return True, ""
    # 没有外部软件时，仍可使用 Python 读取标准 ZIP。
    if not src.lower().endswith(".zip"):
        return False, "请先选择压缩软件"
    try:
        with zipfile.ZipFile(src) as z:
            infos = z.infolist()
            if any(i.flag_bits & 1 for i in infos) and not pwd:
                return False, "源文件已加密，请填写源密码"
            if any(i.flag_bits & 1 for i in infos):
                z.setpassword(pwd.encode("utf-8"))
            for i in infos:
                if i.is_dir():
                    continue
                z.extract(i, ex_dir)
        return True, ""
    except Exception as e:
        return False, "解压失败: %r" % (e,)


def collect_files(ex_dir):
    """返回解压目录下所有文件的相对路径（正斜杠，排序）。"""
    def on_error(exc):
        raise exc

    out = []
    for root, _, fns in os.walk(ex_dir, onerror=on_error):
        for fn in fns:
            rel = os.path.relpath(os.path.join(root, fn), ex_dir).replace(os.sep, "/")
            out.append(rel)
    return sorted(out)


def verify_extracted(ex_dir, entries, log):
    """对照源 ZIP 条目的文件名/大小/CRC32 验证解压完整性。"""
    files = [e for e in entries if not e[0].endswith("/")]
    for item in files:
        name, size, crc, flags, extra = item[:5]
        p = os.path.join(ex_dir, *name.replace("\\", "/").split("/"))
        if not os.path.isfile(p):
            raise RuntimeError("解压缺失文件: " + name)
        if os.path.getsize(p) != size:
            raise RuntimeError("解压文件大小不符: " + name)
        # 7-Zip 写入的 AE-2 字段可能在时间戳之后。只有 AE-2 允许省略 CRC。
        aes = zip_extra(extra, 0x9901)
        omitted_crc = flags & 1 and crc == 0 and len(aes) == 7 and aes[:4] == b"\x02\x00AE"
        if not omitted_crc and crc32_file(p) != crc:
            raise RuntimeError("解压文件 CRC 不符: " + name)
    actual = collect_files(ex_dir)
    if len(actual) != len(files):
        raise RuntimeError("解压文件数 %d != 源包条目数 %d" % (len(actual), len(files)))


def create_zip_crypto(tool, out_path, ex_dir, names, opts, log):
    """用当前软件生成 ZipCrypto 加密 ZIP。"""
    if tool_name(tool) != BANDIZIP:
        cmd = zip_command(tool, out_path, opts.password, opts.store_only)
        rc, _ = run_cmd(cmd, cwd=ex_dir)
        if rc or not os.path.isfile(out_path):
            raise RuntimeError(f"{tool_name(tool)} 加密压缩失败（代码 {rc}）")
        return
    level = "0" if opts.store_only else "5"
    batches = []
    cur, cur_len = [], 0
    for n in names:
        n_len = len(n.encode("utf-16-le")) + 3
        if cur and cur_len + n_len > CMD_LIMIT:
            batches.append(cur)
            cur, cur_len = [], 0
        cur.append(n)
        cur_len += n_len
    if cur:
        batches.append(cur)

    for bi, batch in enumerate(batches):
        cmd = [tool, "c" if bi == 0 else "a", "-l:" + level,
               "-p:" + opts.password, "-y", out_path] + batch
        rc, out = run_cmd(cmd, cwd=ex_dir)
        if rc != 0 or not os.path.isfile(out_path):
            raise RuntimeError("加密压缩失败: " + out.strip()[-240:])
    if len(batches) > 1:
        log("  文件较多，已分 %d 批写入" % len(batches))


def create_zip_aes(out_path, ex_dir, names, opts, log):
    """用 pyzipper 生成 AES-256 加密 ZIP（流式写入，不整包读入内存）。"""
    if pyzipper is None:
        raise RuntimeError("缺少 pyzipper，无法使用 AES-256 模式")
    comp = pyzipper.ZIP_STORED if opts.store_only else pyzipper.ZIP_DEFLATED
    with pyzipper.AESZipFile(out_path, "w", compression=comp,
                             encryption=pyzipper.WZ_AES, allowZip64=True) as z:
        z.setpassword(opts.password.encode("utf-8"))
        for n in names:
            z.write(os.path.join(ex_dir, *n.split("/")), arcname=n)


def verify_new_zip(out_path, expected, opts, log):
    """校验新包条目与加密标志，并用正确密码完整解密测试。"""
    with zipfile.ZipFile(out_path) as z:
        # 7-Zip 也会写入不含数据的目录项，只检查实际文件的加密和完整性。
        infos = [i for i in z.infolist() if not (i.is_dir() and i.file_size == 0)]
    # WinZip AES 规范将 CRC 字段置 0 以防泄露明文校验值，故 AES 模式先比对条目名与大小，
    # 再由下方的完整密码解密测试验证内容 CRC。
    if opts.enc_mode == "aes":
        got = sorted((i.filename.replace("\\", "/"), i.file_size) for i in infos)
        want = sorted((n, s) for n, s, _ in expected)
    else:
        got = sorted((zip_entry_name(i).replace("\\", "/"), i.file_size, i.CRC) for i in infos)
        want = sorted(expected)
    if got != want:
        raise RuntimeError("新包条目与原内容不一致")
    if not infos or not all(i.flag_bits & 1 for i in infos):
        raise RuntimeError("新包存在未加密条目")
    for i in infos:
        if opts.enc_mode == "aes":
            aes = zip_extra(i.extra, 0x9901)
            if len(aes) != 7 or aes[2:5] != b"AE\x03":
                raise RuntimeError("AES-256 标记缺失: " + i.filename)
        else:
            if i.compress_size < 12:
                raise RuntimeError("ZipCrypto 加密头异常: " + i.filename)
            if opts.store_only and i.compress_size != i.file_size + 12:
                raise RuntimeError("ZipCrypto 仅存储长度异常: " + i.filename)

    if opts.tool_path:
        rc, out = run_cmd(read_command(opts.tool_path, out_path, opts.password))
        error = read_error(opts.tool_path, rc, out)
        if error == "password" and not opts.password.isascii():
            raise RuntimeError("无法验证新包密码，请尝试使用英文、数字和半角符号作为新密码")
        if error:
            raise RuntimeError(f"{tool_name(opts.tool_path)} 新包校验失败（代码 {rc}）")
    elif pyzipper is not None:
        with pyzipper.AESZipFile(out_path) as z:
            z.setpassword(opts.password.encode("utf-8"))
            for info in z.infolist():
                with z.open(info) as f:
                    while f.read(CHUNK):
                        pass
    else:
        raise RuntimeError("无法校验新包（缺少压缩软件与 pyzipper）")


def wrong_password_rejected(out_path, password):
    """用错误密码完整读取首个条目，必须因 CRC/密码校验失败。"""
    if pyzipper is None:
        return True, "跳过（无 pyzipper）"
    wrong = ("__wrong__" + password + "_ziplock_check")
    if wrong == password:
        wrong += "x"
    try:
        with pyzipper.AESZipFile(out_path) as z:
            z.setpassword(wrong.encode("utf-8"))
            with z.open(next(i for i in z.infolist() if not i.is_dir())) as f:
                while f.read(CHUNK):
                    pass
        return False, "错误密码竟能完整读取"
    except Exception as e:
        return True, type(e).__name__


def file_manifest(folder, names, check_cancel):
    result = []
    for name in names:
        check_cancel()
        path = os.path.join(folder, name)
        result.append((name, os.path.getsize(path), crc32_file(path)))
    return result


def verify_native_archive(tool, archive, pwd, expected, verify_dir, check_cancel):
    """确认实际格式及加密状态，并用新密码独立解压，逐文件比对。"""
    signatures = {".7z": b"7z\xbc\xaf\x27\x1c", ".rar": b"Rar!\x1a\x07"}
    ext = os.path.splitext(archive)[1].lower()
    with open(archive, "rb") as f:
        if not f.read(8).startswith(signatures[ext]):
            raise RuntimeError("新包实际格式与目标格式不符")
    rc, out = run_cmd(read_command(tool, archive, ""))
    if read_error(tool, rc, out) != "password":
        raise RuntimeError("无法确认新包已加密，原件已保留")
    check_cancel()
    rc, out = run_cmd(read_command(tool, archive, pwd, verify_dir))
    if read_error(tool, rc, out, testing=False):
        raise RuntimeError("使用新密码解压校验失败，原件已保留")
    actual = file_manifest(verify_dir, collect_files(verify_dir), check_cancel)
    if actual != expected:
        raise RuntimeError("新包文件名、大小或 CRC32 与原内容不一致")


def save_verified_archive(src, packed, opts):
    """保留格式时按原文件名保存，仅显式转 ZIP 时改变后缀。"""
    folder, name = os.path.split(src)
    stem, ext = os.path.splitext(name)
    target_ext = opts.target_ext(src)
    converting = target_ext != ext.lower()
    if os.path.splitext(packed)[1].lower() != target_ext:
        raise ValueError("输出文件与所选格式不符")
    if opts.replace_original and not converting:
        os.replace(packed, src)
        return "已替换原文件"

    dest_dir = folder if opts.replace_original else (
        opts.output_dir or os.path.join(folder, "ZipLock加密输出"))
    os.makedirs(dest_dir, exist_ok=True)
    if converting:
        ext = target_ext
    dest = os.path.join(dest_dir, stem + ext)
    # 同目录可能还有待处理的同名 ZIP；转换时不能覆盖它。
    overwrite = (not opts.replace_original and opts.overwrite_existing
                 and not os.path.samefile(folder, dest_dir))
    if not overwrite:
        k = 1
        while os.path.lexists(dest):
            dest = os.path.join(dest_dir, f"{stem}_加密{k}{ext}")
            k += 1
    if opts.replace_original:
        # 先把校验好的 ZIP 移到源目录。Windows 上若目标已存在，rename 会失败。
        os.rename(packed, dest)
        try:
            os.remove(src)
        except OSError:
            return f"已生成 {os.path.basename(dest)}，原件未能移除"
        return f"已替换为 {os.path.basename(dest)}"
    shutil.move(packed, dest)
    return "已另存: " + os.path.basename(dest)


def process_one(src, opts, idx, log, cancel, do_negative_test=False):
    """处理单个压缩包，返回 (status, note)。status: done / skip / error / cancelled"""
    def check_cancel():
        if cancel.is_set():
            raise Cancelled()

    src = os.path.abspath(src)
    name = os.path.basename(src)
    t0 = time.time()
    if not opts.password:
        return "error", "新密码不能为空"
    if not os.path.isfile(src):
        return "error", "文件不存在"
    if os.path.getsize(src) == 0:
        return "error", "0 字节，可能尚未下载完成"

    src_entries = None
    use_source_password = opts.allow_encrypted_source
    if src.lower().endswith(".zip"):
        try:
            src_entries = list_zip_entries(src)
        except Exception as e:
            return "error", "无法读取 ZIP 目录（可能损坏或未下载完成）: %s" % str(e)[:100]
        encrypted = any(e[3] & 1 for e in src_entries)
        if encrypted and not opts.allow_encrypted_source:
            return "skip", "源包已加密，请勾选“允许处理已加密包”并填写源密码"
        use_source_password = encrypted
    elif src.lower().endswith((".rar", ".7z")):
        if not opts.tool_path:
            return "error", "处理 RAR / 7Z 请先选择 Bandizip、7-Zip 或 WinRAR"
    else:
        return "error", "不支持的压缩包格式"

    # RAR / 7Z 可能连文件名都加密，需要在读取目录之前传递源密码。
    # 与 ZIP 一致，源密码留空时使用新密码，未启用时忽略输入框残留值。
    pwd_for_src = (opts.source_password or opts.password) if use_source_password else ""

    # 先测试源包完整性，避免对半截文件做无谓解压
    if opts.tool_path:
        try:
            failure = check_source(opts.tool_path, src, pwd_for_src, opts.allow_encrypted_source)
        except (OSError, ValueError) as exc:
            return "error", f"无法完成源包校验：{exc}"
        if failure:
            return failure

    target_ext = opts.target_ext(src)
    if target_ext != ".zip":
        try:
            writer = native_writer(target_ext, opts.tool_path, opts.available_tools)
        except ValueError as exc:
            return "error", str(exc)

    if cancel.is_set():
        return "cancelled", "已取消"
    parent = os.path.dirname(src)
    run_id = uuid.uuid4().hex[:8]
    work = os.path.join(parent, "_ziplock_tmp_" + run_id)
    ex_dir = os.path.join(work, "extract")
    packed = os.path.join(work, "packed" + target_ext)
    os.makedirs(ex_dir, exist_ok=True)
    try:
        ok, err = extract_archive(opts.tool_path, src, ex_dir, pwd_for_src, log)
        if not ok:
            return "error", err
        check_cancel()

        names = collect_files(ex_dir)
        if not names:
            # WinRAR 打开加密文件头的 7Z 时，密码不符也可能返回 0 且没有输出。
            if src.lower().endswith(".7z") and tool_name(opts.tool_path) == WINRAR:
                status = "error" if opts.allow_encrypted_source else "skip"
                return status, "WinRAR 未解出文件，请检查 7Z 是否为空或需要正确的源密码"
            return "error", "压缩包内没有可解压的文件"

        if src_entries is not None:
            verify_extracted(ex_dir, src_entries, log)
        else:
            log("  已解压 %d 个文件（非 ZIP 源包，按解压结果校验）" % len(names))

        expected = file_manifest(ex_dir, names, check_cancel)
        check_cancel()

        if target_ext == ".zip":
            method = "AES-256" if opts.enc_mode == "aes" else "ZipCrypto"
            log(f"  正在生成 ZIP（{method}）...")
            if opts.enc_mode == "aes":
                create_zip_aes(packed, ex_dir, names, opts, log)
            else:
                if not opts.tool_path:
                    return "error", "ZipCrypto 模式请先选择 Bandizip、7-Zip 或 WinRAR"
                create_zip_crypto(opts.tool_path, packed, ex_dir, names, opts, log)
            check_cancel()
            log("  正在校验新包结构与密码...")
            verify_new_zip(packed, expected, opts, log)
            if do_negative_test and opts.verify_wrong_password:
                ok, detail = wrong_password_rejected(packed, opts.password)
                if not ok:
                    raise RuntimeError("错误密码反例校验失败: " + detail)
                log("  错误密码反例校验通过（%s）" % detail)
        else:
            log(f"  正在使用 {tool_name(writer)} 生成加密 {target_ext[1:].upper()}...")
            cmd = native_command(writer, packed, opts.password, opts.store_only)
            rc, _ = run_cmd(cmd, cwd=ex_dir)
            if rc or not os.path.isfile(packed):
                raise RuntimeError(f"{tool_name(writer)} 打包失败（代码 {rc}）")
            check_cancel()
            log("  正在校验格式、密码和文件内容...")
            cleanup_dir(ex_dir)
            verify_dir = os.path.join(work, "verify")
            os.mkdir(verify_dir)
            verify_native_archive(writer, packed, opts.password, expected, verify_dir, check_cancel)
        check_cancel()

        # 到这里新包已完全验证，才动源文件
        size = human_size(os.path.getsize(packed))
        action = save_verified_archive(src, packed, opts)
        note = "%s · %s · %.1fs" % (action, size, time.time() - t0)
        log("完成: %s (%s)" % (name, note))
        return "done", note
    except Cancelled:
        return "cancelled", "已取消"
    except Exception as e:
        return "error", str(e)[:180]
    finally:
        # 只清理本次执行的临时目录，绝不触碰源文件
        cleanup_dir(work)


# ---------------------------------------------------------------- 批处理线程

class JobRunner(threading.Thread):
    def __init__(self, files, opts, events):
        super().__init__(daemon=True)
        self.files = list(files)
        self.opts = opts
        self.events = events
        self.cancel = threading.Event()
        self.negative_done = False

    def run(self):
        stats = {"done": 0, "skip": 0, "error": 0, "cancelled": 0}
        self.events.put(("progress", 0, len(self.files)))
        format_label = "保留原格式" if self.opts.output_format == "original" else "统一转 ZIP"
        self.events.put(("log", f"开始处理，共 {len(self.files)} 个文件｜{format_label}"))
        for idx, path in enumerate(self.files, 1):
            if self.cancel.is_set():
                self.events.put(("log", "用户取消，中止剩余任务"))
                break
            self.events.put(("status", path, "处理中", ""))
            self.events.put(("progress", idx - 1, len(self.files)))
            self.events.put(("log", "[%d/%d] %s" % (idx, len(self.files), os.path.basename(path))))
            log = lambda m: self.events.put(("log", "  " + m))
            do_neg = not self.negative_done and self.opts.target_ext(path) == ".zip"
            # 预检期间也可能收到取消请求，或遇到已移走、无权访问的文件。
            try:
                status, note = process_one(path, self.opts, idx, log, self.cancel, do_neg)
            except Cancelled:
                status, note = "cancelled", "已取消"
            except (OSError, subprocess.SubprocessError) as exc:
                status, note = "error", str(exc)
            if status in ("skip", "error"):
                log(STATUS_TEXT[status] + "：" + note)
            if status == "done" and do_neg:
                self.negative_done = True
            stats[status] += 1
            self.events.put(("status", path, status, note))
            self.events.put(("progress", idx, len(self.files)))
        self.events.put(("done", stats))


STATUS_TEXT = {
    "done": "已完成",
    "skip": "已跳过",
    "error": "失败",
    "cancelled": "已取消",
    "处理中": "处理中",
    "等待": "等待",
}


# ---------------------------------------------------------------- 命令行模式（便于自动化/测试）

def cli_main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="ZipLock 命令行模式")
    ap.add_argument("--path", nargs="+", required=True, help="文件或文件夹")
    ap.add_argument("--password", required=True)
    ap.add_argument("--format", choices=("original", "zip"), default="original",
                    help="默认保留原格式，zip 统一转为 ZIP")
    ap.add_argument("--enc", choices=("zipcrypto", "aes"), default="zipcrypto", help="仅用于 ZIP 输出")
    ap.add_argument("--mode", choices=("replace", "copy"), default="replace")
    ap.add_argument("--output", default="")
    ap.add_argument("--tool", "--bz", help="指定 bz.exe、7z.exe、7zz.exe 或 WinRAR.exe 的路径")
    ap.add_argument("--allow-encrypted", action="store_true")
    ap.add_argument("--source-password", default="")
    ap.add_argument("--report", default="")
    args = ap.parse_args(argv)
    try:
        tools = discover_tools()
        tool = resolve_tool(args.tool) if args.tool else next(iter(tools), "")
    except ValueError as exc:
        ap.error(str(exc))
    if not args.password:
        ap.error("新密码不能为空")

    files = []
    for p in args.path:
        if os.path.isdir(p):
            for root, dirs, fns in os.walk(p):
                dirs[:] = [d for d in dirs if not d.startswith("_ziplock_tmp_")]
                for fn in sorted(fns):
                    if fn.lower().endswith(SUPPORTED_EXT):
                        files.append(os.path.join(root, fn))
        elif os.path.isfile(p):
            files.append(p)
    files.sort()
    opts = JobOptions(
        password=args.password, enc_mode=args.enc,
        replace_original=(args.mode == "replace"), output_dir=args.output,
        allow_encrypted_source=args.allow_encrypted,
        source_password=args.source_password, tool_path=tool,
        available_tools=tuple(tools), output_format=args.format,
    )
    lines = []
    stats = {"done": 0, "skip": 0, "error": 0, "cancelled": 0}
    neg_done = False
    for idx, f in enumerate(files, 1):
        def log(m):
            s = "  " + m
            lines.append(s)
            print(s, flush=True)
        print("[%d/%d] %s" % (idx, len(files), os.path.basename(f)), flush=True)
        st, note = process_one(f, opts, idx, log, threading.Event(),
                               do_negative_test=(not neg_done))
        if st == "done" and opts.target_ext(f) == ".zip":
            neg_done = True
        stats[st] += 1
        print("  -> %s : %s" % (st, note), flush=True)
        lines.append("%s | %s | %s" % (st, f, note))
    summary = "SUMMARY %s" % stats
    print(summary, flush=True)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as w:
            w.write("\n".join(lines + [summary]) + "\n")
    return 0 if stats["error"] == 0 else 2


# ---------------------------------------------------------------- 图形界面

class ZipLockGUI:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.runner = None
        self.files = []
        self.path_items = {}
        self.item_paths = {}
        self.tools = discover_tools()
        self.tool_path = self.tools[0] if self.tools else ""
        self._build_ui()
        self.root.after(100, self._poll)

    def _build_ui(self):
        root = self.root
        self.theme = Theme(root)
        p, font = self.theme.px, self.theme.font
        root.title(APP_TITLE)
        root.geometry("%dx%d" % (p(1080), min(p(760), root.winfo_screenheight()-90)))
        root.minsize(p(900), p(660))
        root.configure(bg=BG)
        root.option_add("*Label.background", WHITE)
        root.option_add("*Label.foreground", INK)
        root.option_add("*Label.font", font(14))
        root.option_add("*Frame.background", WHITE)
        root.option_add("*Button.cursor", "hand2")

        self.window = tk.Frame(root, bg=BG)
        self.window.pack(fill="both", expand=True)
        header = tk.Frame(self.window, padx=p(24), pady=p(12))
        header.pack(fill="x")
        brand = ttk.Frame(header, style="Brand.TFrame", padding=p(9))
        brand.pack(side="left")
        tk.Label(brand, text="\ue72e", font=font(21, family="Segoe MDL2 Assets"),
                 bg=BLUE, fg=WHITE, padx=0, pady=0).pack()
        tk.Label(header, text=APP_NAME, font=font(23, True, "Segoe UI")).pack(side="left", padx=p(10))
        tk.Frame(header, width=1, height=p(20), bg=LINE).pack(side="left", padx=(p(4), p(14)))
        tk.Label(header, text="批量压缩包加密", fg=MUTED).pack(side="left")
        self.tool_btn = ttk.Button(header, text="压缩软件  ▾", style="Outline.TButton",
                                   command=self._tool_menu)
        self.tool_btn.pack(side="right")
        self.tool_menu = tk.Menu(root, tearoff=False, font=font(13))
        self.tool_label = tk.Label(header, font=font(13))
        self.tool_label.pack(side="right", padx=p(16))
        self._refresh_tool()
        tk.Frame(self.window, bg=LINE, height=1).pack(fill="x")

        footer = tk.Frame(self.window, padx=p(24), pady=p(14))
        footer.pack(side="bottom", fill="x")
        tk.Frame(self.window, bg=LINE, height=1).pack(side="bottom", fill="x")
        self.start_btn = ttk.Button(footer, text="开始处理", style="Primary.TButton",
                                    command=self.start, width=13)
        self.start_btn.pack(side="right", padx=(p(16), 0))
        self.cancel_btn = ttk.Button(footer, text="取消", style="Cancel.TButton",
                                     command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="right", padx=(p(24), 0))
        self.status_var = tk.StringVar(value="就绪，等待添加文件")
        self.progress_var = tk.StringVar(value="0%")
        tk.Label(footer, textvariable=self.progress_var, fg=BLUE, font=font(13, True)).pack(anchor="e")
        tk.Label(footer, textvariable=self.status_var, font=font(13)).place(x=0, y=0)
        self.prog = ttk.Progressbar(footer, mode="determinate", maximum=1)
        self.prog.pack(fill="x", pady=(p(9), 0))

        body = tk.Frame(self.window, bg=BG, padx=p(20), pady=p(16))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, minsize=p(348))
        body.rowconfigure(0, weight=3, uniform="panels")
        body.rowconfigure(1, weight=1, uniform="panels")
        files = ttk.Frame(body, style="Card.TFrame", padding=p(18))
        files.grid(row=0, column=0, sticky="nsew", pady=(0, p(14)))
        logs = ttk.Frame(body, style="Card.TFrame", padding=(p(18), p(12)))
        logs.grid(row=1, column=0, sticky="nsew")
        panel = tk.Frame(body, bg=BG)
        panel.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(p(16), 0))
        settings = ttk.Frame(panel, style="Card.TFrame", padding=(p(20), p(12)))
        settings.place(relwidth=1, relheight=1)
        self._build_queue(files)
        self._build_log(logs)
        self._build_settings(settings)
        self._enable_drop()
        self._log("新压缩包通过密码和 CRC 校验后，才会替换原文件。")

    def _build_queue(self, parent):
        p, font = self.theme.px, self.theme.font
        bar = tk.Frame(parent)
        bar.pack(fill="x", pady=(0, p(15)))
        self.theme.heading(bar, "\ue8fd", "文件队列")
        badge = ttk.Frame(bar, style="Badge.TFrame", padding=(p(8), p(1)))
        badge.pack(side="left", padx=p(8))
        self.count_label = tk.Label(badge, text="0", bg=TINT, fg=BLUE, font=font(13, True))
        self.count_label.pack()
        self.folder_btn = ttk.Button(bar, text="添加文件夹", style="Outline.TButton", command=self.add_folder)
        self.folder_btn.pack(side="right")
        self.add_btn = ttk.Button(bar, text="＋ 添加文件", style="Add.TButton", command=self.add_files)
        self.add_btn.pack(side="right", padx=p(9))

        content = tk.Frame(parent, width=1, height=1)
        content.pack(fill="both", expand=True)
        listing = tk.Frame(content)
        listing.place(relwidth=1, relheight=1)
        actions = tk.Frame(listing)
        actions.pack(side="bottom", fill="x", pady=(p(6), 0))
        self.queue_hint = tk.Label(actions, fg=MUTED, font=font(13))
        self.queue_hint.pack(side="left")
        self.clear_btn = ttk.Button(actions, text="清空", style="Quiet.TButton", command=self.clear_files)
        self.clear_btn.pack(side="right")
        self.remove_btn = ttk.Button(actions, text="移除选中", style="Quiet.TButton", command=self.remove_selected)
        self.remove_btn.pack(side="right")
        self.tree = ttk.Treeview(listing, columns=("name", "size", "status", "note"),
                                 show="headings", selectmode="extended")
        for col, txt, width in (("name", "文件名", 195), ("size", "大小", 85),
                                ("status", "状态", 76), ("note", "说明", 105)):
            self.tree.heading(col, text=txt, anchor="w")
            self.tree.column(col, width=p(width), minwidth=p(64), anchor="w", stretch=col in ("name", "note"))
        vsb = ttk.Scrollbar(listing, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        for tag, color in (("done", GREEN), ("error", RED), ("skip", "#a8610c"), ("处理中", BLUE)):
            self.tree.tag_configure(tag, foreground=color)
        self.tree.bind("<Delete>", lambda e: self.remove_selected())
        self.drop_area = DropArea(content, self.theme, self.add_files)
        self.drop_area.place(relwidth=1, relheight=1)

    def _build_log(self, parent):
        p, font = self.theme.px, self.theme.font
        bar = tk.Frame(parent)
        bar.pack(fill="x", pady=(0, p(8)))
        self.theme.heading(bar, "\ue756", "运行日志")
        ttk.Button(bar, text="保存日志", style="Quiet.TButton", command=self.save_log).pack(side="right")
        ttk.Button(bar, text="清空", style="Quiet.TButton",
                   command=lambda: self.log_text.delete("1.0", "end")).pack(side="right")
        tk.Frame(parent, bg=LINE, height=1).pack(fill="x", pady=(0, p(8)))
        self.log_text = tk.Text(parent, height=2, width=1, fg="#455571", font=font(13),
                                wrap="char", relief="flat", bd=0, spacing3=p(5))
        lsb = ttk.Scrollbar(parent, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=lsb.set)
        lsb.pack(side="right", fill="y")
        self.log_text.pack(fill="both", expand=True)
        self.log_text.tag_configure("time", foreground="#8393ab")
        self.log_text.tag_configure("err", foreground=RED)
        self.log_text.tag_configure("ok", foreground=GREEN)

    def _build_settings(self, parent):
        p, font = self.theme.px, self.theme.font
        bar = tk.Frame(parent)
        bar.pack(fill="x", pady=(p(3), p(7)))
        self.theme.heading(bar, "\ue9e9", "加密设置")
        self.show_var = tk.BooleanVar()
        ttk.Checkbutton(bar, text="显示密码", variable=self.show_var, command=self._toggle_pwd).pack(side="right")
        self.pwd_var, self.pwd2_var = tk.StringVar(), tk.StringVar()
        self.src_pwd_var, self.out_var = tk.StringVar(), tk.StringVar()
        self.enc_var = tk.StringVar(value="zipcrypto")
        self.format_var = tk.StringVar(value="original")
        self.mode_var = tk.IntVar(value=1)
        self.store_var = tk.BooleanVar(value=True)
        self.enc_src_var, self.overwrite_var = tk.BooleanVar(), tk.BooleanVar()

        def choices(title, var, options, command, inline=False):
            group = tk.Frame(parent)
            group.pack(fill="x", expand=True, pady=p(2))
            label = tk.Label(group, text=title, font=font(14, True), anchor="w")
            if inline:
                label.configure(width=8)
                label.pack(side="left")
            else:
                label.pack(anchor="w", pady=(0, p(4)))
            row = tk.Frame(group)
            row.pack(fill="x", expand=True)
            row.columnconfigure((0, 1), weight=1, uniform="half")
            for i, (value, text) in enumerate(options):
                ttk.Radiobutton(row, text=text, variable=var, value=value, style="Choice.TRadiobutton",
                                command=command).grid(row=0, column=i, sticky="ew", padx=(p(8*i), 0))
            return group, row

        labels = []
        def password(title, variable):
            row = tk.Frame(parent)
            row.pack(fill="x", expand=True, pady=p(3))
            label = tk.Label(row, text=title, font=font(14, True))
            label.pack(anchor="w", pady=(0, p(4)), padx=(0, p(10)))
            labels.append(label)
            entry = ttk.Entry(row, textvariable=variable, show="●", style="Field.TEntry", width=1)
            entry.pack(fill="x", expand=True)
            return entry

        self.pwd_entry = password("压缩密码", self.pwd_var)
        self.pwd2_entry = password("确认密码", self.pwd2_var)
        def resize(event):
            side = "left" if event.height < p(560) else "top"
            for label in labels:
                label.pack_configure(side=side)
        parent.bind("<Configure>", resize)

        choices("输出格式", self.format_var, [("original", "保留原格式"), ("zip", "统一转 ZIP")],
                self._toggle_format, inline=True)
        _, self.zip_choices = choices("ZIP 加密", self.enc_var, [("zipcrypto", "ZipCrypto"), ("aes", "AES-256")],
                                      self._toggle_format, inline=True)
        self.enc_hint = tk.Label(parent, fg=MUTED, font=font(12))
        self.enc_hint.pack(anchor="w")

        output, _ = choices("输出方式", self.mode_var, [(1, "验证后替换"), (0, "另存到文件夹")], self._toggle_mode)
        self.replace_hint = tk.Label(output, fg=MUTED, font=font(12))
        self.copy_options = tk.Frame(output)
        row = tk.Frame(self.copy_options)
        row.pack(fill="x", pady=(0, p(6)))
        self.out_btn = ttk.Button(row, text="浏览", style="Outline.TButton", command=self.pick_out)
        self.out_btn.pack(side="right", padx=(p(6), 0))
        self.out_entry = ttk.Entry(row, textvariable=self.out_var, style="Field.TEntry", width=1)
        self.out_entry.pack(fill="x", expand=True)
        ttk.Checkbutton(self.copy_options, text="另存时覆盖同名文件", variable=self.overwrite_var).pack(anchor="w")

        self.extra = tk.Frame(parent)
        self.extra.pack(fill="x", expand=True, pady=(p(5), 0))
        tk.Frame(self.extra, height=1, bg=LINE).pack(fill="x", pady=(0, p(7)))
        ttk.Checkbutton(self.extra, text="仅存储，不二次压缩", variable=self.store_var).pack(anchor="w")
        ttk.Checkbutton(self.extra, text="允许处理已加密包（ZIP / RAR / 7Z）", variable=self.enc_src_var,
                        command=self._toggle_source).pack(anchor="w", pady=(p(6), 0))
        self.source_row = tk.Frame(self.extra)
        tk.Label(self.source_row, text="源密码").pack(side="left", padx=(0, p(8)))
        self.src_pwd_entry = ttk.Entry(self.source_row, textvariable=self.src_pwd_var, show="●",
                                       style="Field.TEntry", width=1)
        self.src_pwd_entry.pack(fill="x", expand=True)
        self._toggle_format()
        self._toggle_mode()

    def _refresh_tool(self):
        if self.tool_path:
            self.tool_label.configure(text=f"●  {tool_name(self.tool_path)} 已连接", fg=GREEN)
        else:
            self.tool_label.configure(text="●  未选择压缩软件", fg="#aa6408")

    def _toggle_pwd(self):
        for entry in (self.pwd_entry, self.pwd2_entry, self.src_pwd_entry):
            entry.configure(show="" if self.show_var.get() else "●")

    def _toggle_format(self):
        keep = self.format_var.get() == "original"
        extensions = {os.path.splitext(path)[1].lower() for path in self.files}
        zip_active = not keep or not extensions or ".zip" in extensions
        for button in self.zip_choices.winfo_children():
            button.configure(state="normal" if zip_active else "disabled")
        self.replace_hint.configure(text="校验通过后按原文件名替换。" if keep else
                                    "校验后替换原件，RAR / 7Z 将转为 ZIP。")
        if keep and extensions.intersection({".rar", ".7z"}):
            hint = "RAR 和 7Z 使用各自格式的加密方式。"
            for ext in sorted(extensions - {".zip"}):
                try:
                    native_writer(ext, self.tool_path, self.tools)
                except ValueError as exc:
                    self.enc_hint.configure(text=str(exc).split("，")[0], fg=RED)
                    return
        else:
            hint = ("ZipCrypto 兼容性较好，安全性较低。" if self.enc_var.get() == "zipcrypto"
                    else "强加密，需使用支持 AES 的解压软件。")
        self.enc_hint.configure(text=hint, fg=MUTED)

    def _toggle_mode(self):
        self.replace_hint.pack_forget()
        self.copy_options.pack_forget()
        current = self.replace_hint if self.mode_var.get() else self.copy_options
        current.pack(anchor="w", fill="x" if not self.mode_var.get() else "none",
                     pady=(self.theme.px(5), 0))

    def _toggle_source(self):
        if self.enc_src_var.get():
            self.source_row.pack(fill="x", pady=(self.theme.px(7), 0))
        else:
            self.source_row.pack_forget()

    def _enable_drop(self):
        try:
            from tkinterdnd2 import DND_FILES, TkinterDnD
            TkinterDnD.require(self.root)
            self.window.drop_target_register(DND_FILES)
            self.window.dnd_bind("<<DropEnter>>", self._drag_enter)
            self.window.dnd_bind("<<DropPosition>>", self._drag_action)
            self.window.dnd_bind("<<DropLeave>>", self._drag_leave)
            self.window.dnd_bind("<<Drop>>", self._drop)
        except (ImportError, RuntimeError, tk.TclError, OSError) as exc:
            self._log(f"拖放组件加载失败，请用按钮添加文件。{exc}")
        else:
            self.drop_area.enabled = True
            self.queue_hint.configure(text="可继续拖入文件或文件夹")

    def _drag_action(self, event):
        return "refuse_drop" if self.runner else "copy"

    def _drag_enter(self, event):
        if not self.runner:
            self.drop_area.dragging = True
            self.drop_area.place(relwidth=1, relheight=1)
            self.drop_area.draw()
        return self._drag_action(event)

    def _drag_leave(self, event):
        self.drop_area.dragging = False
        self._refresh_queue()

    def _drop(self, event):
        self._drag_leave(event)
        if self.runner:
            return "refuse_drop"
        try:
            paths = self.root.tk.splitlist(event.data)
        except (ValueError, tk.TclError):
            self._log("无法识别拖入的路径，请用按钮添加文件。")
            return "refuse_drop"
        self._add_paths(paths)
        return "copy"

    def _refresh_queue(self):
        self._toggle_format()
        self.count_label.configure(text=str(len(self.files)))
        if self.files:
            self.drop_area.place_forget()
        else:
            self.drop_area.place(relwidth=1, relheight=1)
            self.drop_area.draw()

    def _log(self, msg):
        self.log_text.insert("end", time.strftime("%H:%M:%S  "), "time")
        tag = "err" if ("失败" in msg or "错误" in msg or "未找到" in msg) else (
            "ok" if "完成:" in msg or "校验通过" in msg else None)
        self.log_text.insert("end", msg + "\n", tag or "")
        self.log_text.see("end")

    def add_files(self):
        paths = filedialog.askopenfilenames(
            title="选择压缩包",
            filetypes=[("压缩包", "*.zip *.rar *.7z"), ("所有文件", "*.*")])
        self._add_paths(paths)

    def add_folder(self):
        d = filedialog.askdirectory(title="选择文件夹（递归查找压缩包）")
        if d:
            self._add_paths([d])

    def _add_paths(self, paths):
        if self.runner or not paths:
            return
        added = 0
        for p in paths:
            if os.path.isdir(p):
                for root, dirs, fns in os.walk(p):
                    dirs[:] = [x for x in dirs if not x.startswith("_ziplock_tmp_")]
                    for fn in sorted(fns):
                        if fn.lower().endswith(SUPPORTED_EXT):
                            added += self._add_one(os.path.join(root, fn))
            elif os.path.isfile(p) and p.lower().endswith(SUPPORTED_EXT):
                added += self._add_one(p)
            elif os.path.isfile(p):
                self._log("不支持的格式: " + os.path.basename(p))
            else:
                self._log("无法访问路径: " + p)
        self._refresh_queue()
        if added:
            self._reset_progress("共 %d 个文件，新增 %d 个" % (len(self.files), added))
        else:
            self.status_var.set("未新增文件，请检查文件格式或是否已在队列中")

    def _add_one(self, p):
        ap = os.path.abspath(p)
        key = os.path.normcase(ap)
        if key in self.path_items:
            return 0
        try:
            size = human_size(os.path.getsize(ap))
        except OSError as exc:
            self._log(f"无法读取文件: {exc}")
            return 0
        self.files.append(ap)
        item = self.tree.insert("", "end", values=(os.path.basename(ap), size,
                                                   "等待", ""), tags=("等待",))
        self.item_paths[item] = ap
        self.path_items[key] = item
        return 1

    def remove_selected(self):
        items = self.tree.selection()
        if not items or self.runner:
            return
        paths = {self.item_paths[i] for i in items}
        self.files = [f for f in self.files if f not in paths]
        for i in items:
            del self.path_items[os.path.normcase(self.item_paths.pop(i))]
            self.tree.delete(i)
        self._refresh_queue()
        self._reset_progress("共 %d 个文件" % len(self.files))

    def clear_files(self):
        if self.runner:
            return
        self.files.clear()
        self.path_items.clear()
        self.item_paths.clear()
        self.tree.delete(*self.tree.get_children())
        self._refresh_queue()
        self._reset_progress("已清空列表")

    def _reset_progress(self, message):
        self.prog.configure(value=0)
        self.progress_var.set("0%")
        self.status_var.set(message)

    def pick_out(self):
        d = filedialog.askdirectory(title="选择加密文件输出文件夹")
        if d:
            self.out_var.set(d)

    def _tool_menu(self):
        menu = self.tool_menu
        menu.delete(0, "end")
        for path in self.tools:
            mark = "✓" if path == self.tool_path else "  "
            menu.add_command(label=f"{mark}  {tool_name(path)}    {path}",
                             command=lambda p=path: self._select_tool(p))
        if self.tools:
            menu.add_separator()
        menu.add_command(label="自动检测", command=self._detect_tools)
        menu.add_command(label="浏览本机程序…", command=self._browse_tool)
        btn = self.tool_btn
        try:
            x = btn.winfo_rootx() + btn.winfo_width() - menu.winfo_reqwidth()
            menu.tk_popup(x, btn.winfo_rooty() + btn.winfo_height())
        finally:
            menu.grab_release()

    def _detect_tools(self):
        found = discover_tools()
        if found:
            self.tools = list(dict.fromkeys(found + self.tools))
            self._select_tool(found[0])
        else:
            messagebox.showinfo("未检测到压缩软件", "请选择 Bandizip、7-Zip 或 WinRAR 的安装位置。")
            self._browse_tool()

    def _browse_tool(self):
        path = filedialog.askopenfilename(
            title="选择 Bandizip、7-Zip 或 WinRAR",
            filetypes=[("压缩软件", "bz.exe Bandizip.exe 7z.exe 7zz.exe 7zFM.exe 7zG.exe WinRAR.exe rar.exe"),
                       ("应用程序", "*.exe")])
        if path:
            self._select_tool(path)

    def _select_tool(self, path):
        try:
            path = resolve_tool(path)
        except ValueError as exc:
            messagebox.showerror("无法使用该程序", str(exc))
            return
        if path not in self.tools:
            self.tools.append(path)
        self.tool_path = path
        self._refresh_tool()
        self._toggle_format()
        self._log(f"已选择 {tool_name(path)}  ·  {path}")

    def save_log(self):
        p = filedialog.asksaveasfilename(title="保存日志", defaultextension=".txt",
                                         filetypes=[("文本文件", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.log_text.get("1.0", "end"))
            self._log("日志已保存: " + p)

    def start(self):
        pwd = self.pwd_var.get()
        if not pwd:
            messagebox.showwarning("缺少密码", "请填写压缩密码")
            return
        if pwd != self.pwd2_var.get():
            messagebox.showerror("密码不一致", "两次输入的密码不一致")
            return
        if not self.files:
            messagebox.showwarning("没有文件", "请先添加要处理的压缩包")
            return
        if not self.tool_path and (self.enc_var.get() == "zipcrypto" or
                                   any(not f.lower().endswith(".zip") for f in self.files)):
            messagebox.showwarning("需要压缩软件", "请在右上角选择 Bandizip、7-Zip 或 WinRAR。")
            return
        if self.mode_var.get() == 0 and not self.out_var.get():
            messagebox.showwarning("缺少输出目录", "请选择另存到的文件夹")
            return
        for c in self.tree.get_children():
            self.tree.item(c, values=(self.tree.item(c, "values")[0],
                                      self.tree.item(c, "values")[1], "等待", ""), tags=("等待",))
        opts = JobOptions(
            password=pwd, enc_mode=self.enc_var.get(),
            replace_original=(self.mode_var.get() == 1),
            output_dir=self.out_var.get(), store_only=self.store_var.get(),
            allow_encrypted_source=self.enc_src_var.get(),
            source_password=self.src_pwd_var.get(),
            overwrite_existing=self.overwrite_var.get(),
            tool_path=self.tool_path, available_tools=tuple(self.tools), output_format=self.format_var.get(),
        )
        self.runner = JobRunner(self.files, opts, self.events)
        self._set_busy(True)
        self.runner.start()
        self._reset_progress("处理中…")

    def _set_busy(self, busy):
        for btn in (self.start_btn, self.add_btn, self.folder_btn, self.remove_btn, self.clear_btn, self.tool_btn):
            btn.configure(state="disabled" if busy else "normal")
        self.cancel_btn.configure(state="normal" if busy else "disabled")
        if not busy:
            self.runner = None

    def cancel(self):
        if self.runner:
            self.runner.cancel.set()
            self.cancel_btn.configure(state="disabled")
            self.status_var.set("正在取消...")

    def _poll(self):
        try:
            while True:
                ev = self.events.get_nowait()
                kind = ev[0]
                if kind == "log":
                    self._log(ev[1])
                elif kind == "status":
                    _, path, status, note = ev
                    item = self.path_items[os.path.normcase(path)]
                    self.tree.set(item, "status", STATUS_TEXT.get(status, status))
                    self.tree.set(item, "note", note)
                    self.tree.item(item, tags=(status,))
                    self.tree.see(item)
                elif kind == "progress":
                    cur, total = ev[1], ev[2]
                    self.prog.configure(maximum=max(total, 1), value=cur)
                    self.progress_var.set("%d%%" % (100 * cur // max(total, 1)))
                elif kind == "done":
                    self._set_busy(False)
                    s = ev[1]
                    msg = "结束：成功 %d / 跳过 %d / 失败 %d / 取消 %d" % (
                        s["done"], s["skip"], s["error"], s["cancelled"])
                    self.status_var.set(msg)
                    self._log(msg)
                    if s["error"]:
                        messagebox.showwarning("处理完成（有失败项）", msg + "\n详情见日志")
                    else:
                        messagebox.showinfo("处理完成", msg)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)


def gui_main():
    if tk is None:
        print("未安装 tkinter，无法启动图形界面；可使用 --cli 模式")
        return 1
    root = tk.Tk()
    ZipLockGUI(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    if "--cli" in sys.argv:
        sys.exit(cli_main([a for a in sys.argv[1:] if a != "--cli"]))
    sys.exit(gui_main())
