# -*- coding: utf-8 -*-
"""
ZipLock — 批量解压、添加密码、重新压缩工具

流程：解压源压缩包 -> 逐文件核对(名称/大小/CRC32) -> 用密码重新压缩
      -> 新包结构校验 + 密码完整性校验 -> 替换原文件 / 另存到指定目录
支持 zip / rar / 7z 源包（由 Bandizip 命令行解压），输出标准加密 ZIP。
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
import traceback
from dataclasses import dataclass, field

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
APP_TITLE = "ZipLock · 批量压缩包加密"
VERSION = "1.0"
SUPPORTED_EXT = (".zip", ".rar", ".7z")
CHUNK = 8 * 1024 * 1024
CMD_LIMIT = 22000  # Windows 命令行长度保护，超出则分批追加


# ---------------------------------------------------------------- 基础工具

def find_bandizip():
    candidates = [
        os.environ.get("ZIPLOCK_BZ", ""),
        r"C:\Program Files\Bandizip\bz.exe",
        r"C:\Program Files (x86)\Bandizip\bz.exe",
    ]
    found = shutil.which("bz.exe")
    if found:
        candidates.append(found)
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return ""


def decode_out(raw):
    for enc in ("utf-8", "gbk", "mbcs"):
        try:
            return raw.decode(enc)
        except Exception:
            pass
    return raw.decode("utf-8", "replace")


def run_cmd(cmd, cwd=None, timeout=7200):
    """执行命令；stdin 置空，避免密码错误时 bz.exe 挂起等待输入。"""
    p = subprocess.run(
        cmd, cwd=cwd, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout
    )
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


def list_zip_entries(path):
    with zipfile.ZipFile(path) as z:
        return [(i.filename, i.file_size, i.CRC, i.flag_bits, i.extra) for i in z.infolist()]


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
    store_only: bool = True              # True: ZIP_STORED(仅存储，图片视频最快) False: DEFLATED
    allow_encrypted_source: bool = False
    source_password: str = ""
    overwrite_existing: bool = False
    bz_path: str = ""
    verify_wrong_password: bool = True   # 首个成功包做错误密码反例校验


# ---------------------------------------------------------------- 核心处理

def extract_archive(bz, src, ex_dir, pwd, log):
    """解压到 ex_dir，返回 True/False 及错误说明。"""
    os.makedirs(ex_dir, exist_ok=True)
    if bz:
        cmd = [bz, "x", "-y", "-o:" + ex_dir]
        if pwd:
            cmd.append("-p:" + pwd)
        cmd.append(src)
        rc, out = run_cmd(cmd)
        if rc != 0:
            return False, "解压失败（压缩包损坏、未下载完成或密码错误）: " + out.strip()[-240:]
        return True, ""
    # 无 Bandizip 时仅支持未加密的标准 ZIP
    if not src.lower().endswith(".zip"):
        return False, "未找到 Bandizip(bz.exe)，无法解压 rar/7z；请在界面中指定 bz.exe 路径"
    try:
        with zipfile.ZipFile(src) as z:
            infos = z.infolist()
            if any(i.flag_bits & 1 for i in infos) and not pwd:
                return False, "源文件已加密，需要 Bandizip 或填写源密码"
            if any(i.flag_bits & 1 for i in infos):
                z.setpassword(pwd.encode("utf-8"))
            for i in infos:
                if i.is_dir():
                    continue
                target = os.path.join(ex_dir, os.path.basename(i.filename))
                with z.open(i) as f, open(target, "wb") as w:
                    shutil.copyfileobj(f, w, CHUNK)
        return True, ""
    except Exception as e:
        return False, "解压失败: %r" % (e,)


def collect_files(ex_dir):
    """返回解压目录下所有文件的相对路径（正斜杠，排序）。"""
    out = []
    for root, _, fns in os.walk(ex_dir):
        for fn in fns:
            rel = os.path.relpath(os.path.join(root, fn), ex_dir).replace(os.sep, "/")
            out.append(rel)
    return sorted(out)


def verify_extracted(ex_dir, entries, log):
    """对照源 ZIP 条目的文件名/大小/CRC32 验证解压完整性。"""
    files = [e for e in entries if not e[0].endswith("/")]
    for item in files:
        name, size, crc, _, extra = item[:5]
        p = os.path.join(ex_dir, *name.replace("\\", "/").split("/"))
        if not os.path.isfile(p):
            raise RuntimeError("解压缺失文件: " + name)
        if os.path.getsize(p) != size:
            raise RuntimeError("解压文件大小不符: " + name)
        # WinZip AES 条目 CRC 字段按规范置 0（完整密码解密测试已校验内容）
        if crc != 0 or not extra.startswith(b"\x01\x99"):
            if crc32_file(p) != crc:
                raise RuntimeError("解压文件 CRC 不符: " + name)
    actual = collect_files(ex_dir)
    if len(actual) != len(files):
        raise RuntimeError("解压文件数 %d != 源包条目数 %d" % (len(actual), len(files)))


def create_zip_crypto(bz, out_path, ex_dir, names, opts, log):
    """用 Bandizip 生成 ZipCrypto 加密 ZIP（超长文件列表自动分批追加）。"""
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
        cmd = [bz, "c" if bi == 0 else "a", "-l:" + level,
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
        infos = z.infolist()
    # WinZip AES 规范将 CRC 字段置 0 以防泄露明文校验值，故 AES 模式先比对条目名与大小，
    # 再由下方的完整密码解密测试验证内容 CRC。
    if opts.enc_mode == "aes":
        got = sorted((i.filename.replace("\\", "/"), i.file_size) for i in infos)
        want = sorted((n, s) for n, s, _ in expected)
    else:
        got = sorted((i.filename.replace("\\", "/"), i.file_size, i.CRC) for i in infos)
        want = sorted(expected)
    if got != want:
        raise RuntimeError("新包条目与原内容不一致")
    if not infos or not all(i.flag_bits & 1 for i in infos):
        raise RuntimeError("新包存在未加密条目")
    for i in infos:
        if opts.enc_mode == "aes":
            # AE-2 扩展字段(0x9901) 标识 WinZip AES 加密
            if not i.extra.startswith(b"\x01\x99"):
                raise RuntimeError("AES-256 标记缺失: " + i.filename)
        else:
            if i.compress_size < 12:
                raise RuntimeError("ZipCrypto 加密头异常: " + i.filename)
            if opts.store_only and i.compress_size != i.file_size + 12:
                raise RuntimeError("ZipCrypto 仅存储长度异常: " + i.filename)

    if opts.bz_path:
        rc, out = run_cmd([opts.bz_path, "t", "-p:" + opts.password, out_path])
        if rc != 0 or "All OK" not in out:
            raise RuntimeError("密码完整性测试未通过: " + out.strip()[-240:])
    elif pyzipper is not None:
        with pyzipper.AESZipFile(out_path) as z:
            z.setpassword(opts.password.encode("utf-8"))
            for info in z.infolist():
                with z.open(info) as f:
                    while f.read(CHUNK):
                        pass
    else:
        raise RuntimeError("无法校验新包（缺少 Bandizip 与 pyzipper）")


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
            with z.open(z.infolist()[0]) as f:
                while f.read(CHUNK):
                    pass
        return False, "错误密码竟能完整读取"
    except Exception as e:
        return True, type(e).__name__


def process_one(src, opts, idx, log, cancel, do_negative_test=False):
    """处理单个压缩包，返回 (status, note)。status: done / skip / error / cancelled"""
    def check_cancel():
        if cancel.is_set():
            raise Cancelled()

    name = os.path.basename(src)
    t0 = time.time()
    if not os.path.isfile(src):
        return "error", "文件不存在"
    if os.path.getsize(src) == 0:
        return "error", "0 字节，可能尚未下载完成"

    src_entries = None
    src_encrypted = False
    if src.lower().endswith(".zip"):
        try:
            src_entries = list_zip_entries(src)
            src_encrypted = bool(src_entries) and all(e[3] & 1 for e in src_entries)
        except Exception as e:
            return "error", "无法读取 ZIP 目录（可能损坏或未下载完成）: %s" % str(e)[:100]

    if src_encrypted and not opts.allow_encrypted_source:
        return "skip", "源文件已加密，跳过（可勾选“允许处理已加密包”以更换密码）"
    if src_encrypted and any(not (e[3] & 1) for e in src_entries):
        return "error", "源文件部分条目加密，状态异常"

    # 先测试源包完整性，避免对半截文件做无谓解压
    if opts.bz_path:
        rc, out = run_cmd([opts.bz_path, "t"] +
                          (["-p:" + (opts.source_password or opts.password)] if src_encrypted else []) + [src])
        if rc != 0 or "All OK" not in out:
            return "error", "源包校验失败（损坏/未下载完成或源密码错误）"

    check_cancel()
    parent = os.path.dirname(src)
    run_id = uuid.uuid4().hex[:8]
    work = os.path.join(parent, "_ziplock_tmp_" + run_id)
    ex_dir = os.path.join(work, "extract")
    out_zip = os.path.join(work, "packed.zip")
    os.makedirs(ex_dir, exist_ok=True)
    try:
        pwd_for_src = (opts.source_password or opts.password) if src_encrypted else ""
        ok, err = extract_archive(opts.bz_path, src, ex_dir, pwd_for_src, log)
        if not ok:
            return "error", err
        check_cancel()

        names = collect_files(ex_dir)
        if not names:
            return "error", "压缩包内没有可解压的文件"

        if src_entries is not None:
            verify_extracted(ex_dir, src_entries, log)
        else:
            log("  已解压 %d 个文件（非 ZIP 源包，按解压结果校验）" % len(names))

        expected = []
        for n in names:
            p = os.path.join(ex_dir, *n.split("/"))
            expected.append((n, os.path.getsize(p), crc32_file(p)))
        check_cancel()

        log("  正在用密码重新压缩（%s）..." % ("AES-256" if opts.enc_mode == "aes" else "ZipCrypto"))
        if opts.enc_mode == "aes":
            create_zip_aes(out_zip, ex_dir, names, opts, log)
        else:
            if not opts.bz_path:
                return "error", "ZipCrypto 模式需要 Bandizip(bz.exe)，请在设置中指定"
            create_zip_crypto(opts.bz_path, out_zip, ex_dir, names, opts, log)
        check_cancel()

        log("  正在校验新包结构与密码...")
        verify_new_zip(out_zip, expected, opts, log)
        if do_negative_test and opts.verify_wrong_password:
            ok, detail = wrong_password_rejected(out_zip, opts.password)
            if not ok:
                raise RuntimeError("错误密码反例校验失败: " + detail)
            log("  错误密码反例校验通过（%s）" % detail)
        check_cancel()

        # 到这里新包已完全验证，才动源文件
        if opts.replace_original:
            os.replace(out_zip, src)
            note = "已替换原文件 · %s · %.1fs" % (human_size(os.path.getsize(src)), time.time() - t0)
        else:
            dest_dir = opts.output_dir or os.path.join(parent, "ZipLock加密输出")
            os.makedirs(dest_dir, exist_ok=True)
            dest = os.path.join(dest_dir, name)
            if os.path.exists(dest) and not opts.overwrite_existing:
                stem, ext = os.path.splitext(name)
                k = 1
                while os.path.exists(os.path.join(dest_dir, "%s_加密%d%s" % (stem, k, ext))):
                    k += 1
                dest = os.path.join(dest_dir, "%s_加密%d%s" % (stem, k, ext))
            shutil.move(out_zip, dest)
            note = "已另存: %s · %.1fs" % (os.path.basename(dest), time.time() - t0)
        log("完成: %s (%s)" % (name, note))
        return "done", note
    except Cancelled:
        return "cancelled", "已取消"
    except Exception as e:
        log("失败: %s -> %s" % (name, e))
        return "error", str(e)[:180]
    finally:
        # 只清理本次执行的临时目录，绝不触碰源文件
        if os.path.exists(out_zip):
            try:
                os.remove(out_zip)
            except Exception:
                pass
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
        self.events.put(("log", "开始处理，共 %d 个文件｜加密方式: %s｜密码长度: %d" % (
            len(self.files), "AES-256" if self.opts.enc_mode == "aes" else "ZipCrypto",
            len(self.opts.password))))
        for idx, path in enumerate(self.files, 1):
            if self.cancel.is_set():
                self.events.put(("log", "用户取消，中止剩余任务"))
                break
            self.events.put(("status", path, "处理中", ""))
            self.events.put(("progress", idx - 1, len(self.files)))
            self.events.put(("log", "[%d/%d] %s" % (idx, len(self.files), os.path.basename(path))))
            log = lambda m: self.events.put(("log", "  " + m))
            do_neg = (not self.negative_done)
            # 预检期间也可能收到取消请求，或遇到已移走、无权访问的文件。
            try:
                status, note = process_one(path, self.opts, idx, log, self.cancel, do_neg)
            except Cancelled:
                status, note = "cancelled", "已取消"
            except (OSError, subprocess.SubprocessError) as exc:
                status, note = "error", str(exc)
                log("失败: " + note)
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
    ap.add_argument("--enc", choices=("zipcrypto", "aes"), default="zipcrypto")
    ap.add_argument("--mode", choices=("replace", "copy"), default="replace")
    ap.add_argument("--output", default="")
    ap.add_argument("--bz", default=find_bandizip())
    ap.add_argument("--allow-encrypted", action="store_true")
    ap.add_argument("--source-password", default="")
    ap.add_argument("--report", default="")
    args = ap.parse_args(argv)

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
        source_password=args.source_password, bz_path=args.bz,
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
        if st == "done" and not neg_done:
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
        self.bz_path = find_bandizip()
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
        ttk.Button(header, text="设置 bz.exe", style="Outline.TButton",
                   command=self.pick_bz).pack(side="right")
        self.bz_label = tk.Label(header, font=font(13))
        self.bz_label.pack(side="right", padx=p(16))
        self._refresh_bz()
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
        self.mode_var = tk.IntVar(value=1)
        self.store_var = tk.BooleanVar(value=True)
        self.enc_src_var, self.overwrite_var = tk.BooleanVar(), tk.BooleanVar()

        def choices(title, var, options, command):
            group = tk.Frame(parent)
            group.pack(fill="x", expand=True, pady=p(2))
            tk.Label(group, text=title, font=font(14, True)).pack(anchor="w", pady=(0, p(4)))
            row = tk.Frame(group)
            row.pack(fill="x")
            row.columnconfigure((0, 1), weight=1, uniform="half")
            for i, (value, text) in enumerate(options):
                ttk.Radiobutton(row, text=text, variable=var, value=value, style="Choice.TRadiobutton",
                                command=command).grid(row=0, column=i, sticky="ew", padx=(p(8*i), 0))
            return group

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

        enc = choices("加密方式", self.enc_var, [("zipcrypto", "ZipCrypto"), ("aes", "AES-256")], self._toggle_enc)
        self.enc_hint = tk.Label(enc, fg=MUTED, font=font(12))
        self.enc_hint.pack(anchor="w", pady=(p(3), 0))
        self._toggle_enc()

        output = choices("输出方式", self.mode_var, [(1, "验证后替换"), (0, "另存到文件夹")], self._toggle_mode)
        self.replace_hint = tk.Label(output, text="校验通过后将覆盖原文件。", fg=MUTED, font=font(12))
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
        ttk.Checkbutton(self.extra, text="允许处理已加密包", variable=self.enc_src_var,
                        command=self._toggle_source).pack(anchor="w", pady=(p(6), 0))
        self.source_row = tk.Frame(self.extra)
        tk.Label(self.source_row, text="源密码").pack(side="left", padx=(0, p(8)))
        self.src_pwd_entry = ttk.Entry(self.source_row, textvariable=self.src_pwd_var, show="●",
                                       style="Field.TEntry", width=1)
        self.src_pwd_entry.pack(fill="x", expand=True)
        self._toggle_mode()

    def _refresh_bz(self):
        if self.bz_path:
            self.bz_label.configure(text="●  Bandizip 已连接", fg=GREEN)
        else:
            self.bz_label.configure(text="●  未找到 Bandizip", fg="#aa6408")

    def _toggle_pwd(self):
        for entry in (self.pwd_entry, self.pwd2_entry, self.src_pwd_entry):
            entry.configure(show="" if self.show_var.get() else "●")

    def _toggle_enc(self):
        self.enc_hint.configure(text="兼容性较好，安全性较低。" if self.enc_var.get() == "zipcrypto"
                                else "强加密，需使用支持 AES 的解压软件。")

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

    def pick_bz(self):
        p = filedialog.askopenfilename(title="选择 Bandizip 控制台程序 bz.exe",
                                       filetypes=[("bz.exe", "bz.exe"), ("所有文件", "*.*")])
        if p:
            self.bz_path = p
            self._refresh_bz()
            self._log("已设置 Bandizip: " + p)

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
            bz_path=self.bz_path,
        )
        self.runner = JobRunner(self.files, opts, self.events)
        self._set_busy(True)
        self.runner.start()
        self._reset_progress("处理中…")

    def _set_busy(self, busy):
        for btn in (self.start_btn, self.add_btn, self.folder_btn, self.remove_btn, self.clear_btn):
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
