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

APP_NAME = "ZipLock"
APP_TITLE = "ZipLock · 批量解压加密码重压工具"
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
        self.events.put(("busy", True))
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
            status, note = process_one(path, self.opts, idx, log, self.cancel, do_neg)
            if status == "done" and do_neg:
                self.negative_done = True
            stats[status] += 1
            self.events.put(("status", path, status, note))
            self.events.put(("progress", idx, len(self.files)))
        self.events.put(("done", stats))
        self.events.put(("busy", False))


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
        self.item_paths = {}
        self.bz_path = find_bandizip()
        self._build_ui()
        self.root.after(100, self._poll)

    def _build_ui(self):
        root = self.root
        root.title(APP_TITLE)
        root.geometry("1020x760")
        root.minsize(900, 660)
        root.configure(bg="#f4f6fa")

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", font=("Microsoft YaHei UI", 9), background="#f4f6fa", foreground="#1f2937")
        style.configure("Card.TFrame", background="#ffffff")
        style.configure("Header.TFrame", background="#1e3a5f")
        style.configure("TButton", padding=(10, 5), font=("Microsoft YaHei UI", 9))
        style.configure("Primary.TButton", background="#2563eb", foreground="#ffffff",
                        borderwidth=0, padding=(14, 7), font=("Microsoft YaHei UI", 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#1d4ed8"), ("disabled", "#93c5fd")])
        style.configure("Danger.TButton", background="#dc2626", foreground="#ffffff",
                        borderwidth=0, padding=(14, 7))
        style.configure("Treeview", background="#ffffff", fieldbackground="#ffffff",
                        rowheight=26, font=("Microsoft YaHei UI", 9))
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"),
                        background="#eef2f7", foreground="#374151")
        style.configure("Horizontal.TProgressbar", background="#2563eb", troughcolor="#e5e7eb",
                        thickness=10, borderwidth=0)
        style.configure("TCheckbutton", background="#ffffff")
        style.configure("TRadiobutton", background="#ffffff")
        style.configure("TLabel", background="#ffffff")

        # 顶栏
        hdr = ttk.Frame(root, style="Header.TFrame", padding=(18, 12))
        hdr.pack(fill="x")
        tk.Label(hdr, text="  ZL  ", bg="#2563eb", fg="white",
                 font=("Segoe UI", 14, "bold")).pack(side="left", padx=(0, 10))
        title_box = tk.Frame(hdr, bg="#1e3a5f")
        title_box.pack(side="left")
        tk.Label(title_box, text="ZipLock  解压加密码重压工具", bg="#1e3a5f", fg="#ffffff",
                 font=("Microsoft YaHei UI", 14, "bold")).pack(anchor="w")
        tk.Label(title_box, text="批量解压 → 逐文件校验 → 加密码重压 → 校验后替换或另存",
                 bg="#1e3a5f", fg="#bfdbfe", font=("Microsoft YaHei UI", 9)).pack(anchor="w")
        self.bz_label = tk.Label(hdr, text="", bg="#1e3a5f", fg="#a7f3d0",
                                 font=("Microsoft YaHei UI", 9))
        self.bz_label.pack(side="right", anchor="e")

        body = tk.Frame(root, bg="#f4f6fa", padx=14, pady=10)
        body.pack(fill="both", expand=True)

        # 文件列表卡片
        card1 = ttk.Frame(body, style="Card.TFrame", padding=12)
        card1.pack(fill="both", expand=False)
        bar = tk.Frame(card1, bg="#ffffff")
        bar.pack(fill="x", pady=(0, 8))
        tk.Label(bar, text="待处理文件", bg="#ffffff", fg="#111827",
                 font=("Microsoft YaHei UI", 10, "bold")).pack(side="left")
        for text, cmd in (("添加文件", self.add_files), ("添加文件夹", self.add_folder),
                          ("移除选中", self.remove_selected), ("清空", self.clear_files)):
            ttk.Button(bar, text=text, command=cmd).pack(side="right", padx=3)
        tk.Label(bar, text="支持 .zip / .rar / .7z", bg="#ffffff", fg="#6b7280").pack(side="right", padx=10)

        tree_frame = tk.Frame(card1, bg="#ffffff")
        tree_frame.pack(fill="both")
        self.tree = ttk.Treeview(tree_frame, columns=("name", "size", "status", "note"),
                                 show="headings", height=9, selectmode="extended")
        for col, txt, w in (("name", "文件名", 480), ("size", "大小", 90),
                            ("status", "状态", 90), ("note", "说明", 250)):
            self.tree.heading(col, text=txt)
            self.tree.column(col, width=w, anchor="w", stretch=(col == "name"))
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.tag_configure("done", foreground="#15803d")
        self.tree.tag_configure("error", foreground="#b91c1c")
        self.tree.tag_configure("skip", foreground="#b45309")
        self.tree.tag_configure("处理中", foreground="#1d4ed8")
        self.tree.bind("<Delete>", lambda e: self.remove_selected())

        # 参数设置卡片
        card2 = ttk.Frame(body, style="Card.TFrame", padding=12)
        card2.pack(fill="x", pady=10)
        tk.Label(card2, text="密码与选项", bg="#ffffff", fg="#111827",
                 font=("Microsoft YaHei UI", 10, "bold")).pack(anchor="w", pady=(0, 8))

        row1 = tk.Frame(card2, bg="#ffffff")
        row1.pack(fill="x", pady=3)
        tk.Label(row1, text="压缩密码：", bg="#ffffff", width=10, anchor="e").pack(side="left")
        self.pwd_var = tk.StringVar()
        self.pwd_entry = ttk.Entry(row1, textvariable=self.pwd_var, show="●", width=30)
        self.pwd_entry.pack(side="left", padx=4)
        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row1, text="显示", variable=self.show_var,
                        command=self._toggle_pwd).pack(side="left", padx=6)
        tk.Label(row1, text="确认密码：", bg="#ffffff").pack(side="left", padx=(18, 0))
        self.pwd2_var = tk.StringVar()
        self.pwd2_entry = ttk.Entry(row1, textvariable=self.pwd2_var, show="●", width=30)
        self.pwd2_entry.pack(side="left", padx=4)

        row2 = tk.Frame(card2, bg="#ffffff")
        row2.pack(fill="x", pady=3)
        tk.Label(row2, text="加密方式：", bg="#ffffff", width=10, anchor="e").pack(side="left")
        self.enc_var = tk.StringVar(value="zipcrypto")
        ttk.Radiobutton(row2, text="ZipCrypto（兼容所有解压软件）", variable=self.enc_var,
                        value="zipcrypto").pack(side="left")
        ttk.Radiobutton(row2, text="AES-256（强加密，需 Bandizip/7-Zip/WinRAR）",
                        variable=self.enc_var, value="aes").pack(side="left", padx=14)
        tk.Label(row2, text="原文件处理：", bg="#ffffff").pack(side="left", padx=(10, 0))
        self.mode_var = tk.IntVar(value=1)
        ttk.Radiobutton(row2, text="验证后替换", variable=self.mode_var,
                        value=1, command=self._toggle_mode).pack(side="left")
        ttk.Radiobutton(row2, text="另存到文件夹", variable=self.mode_var,
                        value=0, command=self._toggle_mode).pack(side="left", padx=6)

        row3 = tk.Frame(card2, bg="#ffffff")
        row3.pack(fill="x", pady=3)
        tk.Label(row3, text="输出文件夹：", bg="#ffffff", width=10, anchor="e").pack(side="left")
        self.out_var = tk.StringVar()
        self.out_entry = ttk.Entry(row3, textvariable=self.out_var, width=68, state="disabled")
        self.out_entry.pack(side="left", padx=4, fill="x", expand=True)
        self.out_btn = ttk.Button(row3, text="浏览...", command=self.pick_out, state="disabled")
        self.out_btn.pack(side="left", padx=4)

        row4 = tk.Frame(card2, bg="#ffffff")
        row4.pack(fill="x", pady=3)
        self.store_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(row4, text="仅存储不二次压缩（图片/视频最快、体积不变）",
                        variable=self.store_var).pack(side="left")
        self.enc_src_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row4, text="允许处理已加密包（更换密码）",
                        variable=self.enc_src_var).pack(side="left", padx=14)
        tk.Label(row4, text="源密码：", bg="#ffffff").pack(side="left", padx=(6, 0))
        self.src_pwd_var = tk.StringVar()
        self.src_pwd_entry = ttk.Entry(row4, textvariable=self.src_pwd_var, show="●",
                                       width=20, state="disabled")
        self.src_pwd_entry.pack(side="left", padx=3)
        self.enc_src_var.trace_add("write", lambda *a: self.src_pwd_entry.configure(
            state="normal" if self.enc_src_var.get() else "disabled"))
        self.overwrite_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(row4, text="另存时覆盖同名文件", variable=self.overwrite_var).pack(side="left", padx=14)

        # 执行与日志卡片
        card3 = ttk.Frame(body, style="Card.TFrame", padding=12)
        card3.pack(fill="both", expand=True)
        act = tk.Frame(card3, bg="#ffffff")
        act.pack(fill="x")
        self.start_btn = ttk.Button(act, text="开始处理", style="Primary.TButton", command=self.start)
        self.start_btn.pack(side="left")
        self.cancel_btn = ttk.Button(act, text="取消", style="Danger.TButton",
                                     command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="left", padx=8)
        ttk.Button(act, text="清空日志", command=lambda: self.log_text.delete("1.0", "end")).pack(side="right", padx=4)
        ttk.Button(act, text="保存日志", command=self.save_log).pack(side="right", padx=4)
        ttk.Button(act, text="设置 bz.exe", command=self.pick_bz).pack(side="right", padx=4)
        self.status_var = tk.StringVar(value="就绪")
        tk.Label(act, textvariable=self.status_var, bg="#ffffff", fg="#4b5563").pack(side="right", padx=14)
        self.prog = ttk.Progressbar(card3, mode="determinate", maximum=1)
        self.prog.pack(fill="x", pady=8)
        self.log_text = tk.Text(card3, height=10, bg="#f9fafb", fg="#374151",
                                font=("Consolas", 9), wrap="none", relief="solid", bd=1)
        lsb = ttk.Scrollbar(card3, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=lsb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")
        self.log_text.tag_configure("err", foreground="#b91c1c")
        self.log_text.tag_configure("ok", foreground="#15803d")

        self._refresh_bz()
        self._log("提示：只有在新压缩包通过完整密码解密与 CRC 校验后，才会替换原文件。")

    def _refresh_bz(self):
        txt = ("Bandizip: " + self.bz_path) if self.bz_path else "未找到 Bandizip：请点“设置 bz.exe”指定"
        self.bz_label.configure(text=txt, fg="#a7f3d0" if self.bz_path else "#fecaca")

    def _toggle_pwd(self):
        show = "" if self.show_var.get() else "●"
        self.pwd_entry.configure(show=show)
        self.pwd2_entry.configure(show=show)

    def _toggle_mode(self):
        on = self.mode_var.get() == 0
        self.out_entry.configure(state="normal" if on else "disabled")
        self.out_btn.configure(state="normal" if on else "disabled")

    def _log(self, msg):
        self.log_text.insert("end", "[%s] %s\n" % (time.strftime("%H:%M:%S"), msg))
        tag = "err" if ("失败" in msg or "错误" in msg or "未找到" in msg) else (
            "ok" if "完成:" in msg or "校验通过" in msg else None)
        if tag:
            self.log_text.tag_add(tag, "end-2l", "end-1c")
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
        self.status_var.set("共 %d 个待处理文件（新增 %d）" % (len(self.files), added))

    def _add_one(self, p):
        ap = os.path.abspath(p)
        if ap in self.files:
            return 0
        self.files.append(ap)
        item = self.tree.insert("", "end", values=(os.path.basename(ap), human_size(os.path.getsize(ap)),
                                                   "等待", ""), tags=("等待",))
        self.item_paths[item] = ap
        return 1

    def remove_selected(self):
        items = self.tree.selection()
        if not items:
            return
        paths = set(self.item_paths.get(i) for i in items)
        self.files = [f for f in self.files if f not in paths]
        for i in items:
            self.item_paths.pop(i, None)
            self.tree.delete(i)
        self.status_var.set("共 %d 个待处理文件" % len(self.files))

    def clear_files(self):
        self.files.clear()
        self.item_paths.clear()
        for i in self.tree.get_children():
            self.tree.delete(i)
        self.status_var.set("已清空列表")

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
                                      self.tree.item(c, "values")[1], "等待", ""))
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
        self.runner.start()
        self.start_btn.configure(state="disabled")
        self.cancel_btn.configure(state="normal")
        self.status_var.set("处理中...")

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
                    for i, p in list(self.item_paths.items()):
                        if p == path:
                            vals = self.tree.item(i, "values")
                            self.tree.item(i, values=(vals[0], vals[1], STATUS_TEXT.get(status, status), note),
                                           tags=(status if status in ("done", "error", "skip", "处理中") else "",))
                            break
                elif kind == "progress":
                    cur, total = ev[1], ev[2]
                    self.prog.configure(maximum=max(total, 1), value=cur)
                elif kind == "busy":
                    self.start_btn.configure(state="normal" if not ev[1] else "disabled")
                    self.cancel_btn.configure(state="normal" if ev[1] else "disabled")
                elif kind == "done":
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
