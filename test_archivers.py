"""压缩软件发现、命令行兼容性与实际读写测试。"""
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

import archivers
import ziplock


class ArchiverTests(unittest.TestCase):
    def test_writer_selection_for_mixed_queue(self):
        tools = ["7z.exe", "WinRAR.exe", "bz.exe"]
        self.assertEqual(archivers.native_writer(".rar", "7z.exe", tools), "WinRAR.exe")
        self.assertEqual(archivers.native_writer(".7z", "WinRAR.exe", tools), "7z.exe")
        self.assertEqual(archivers.native_writer(".7z", "bz.exe", tools), "bz.exe")
        with self.assertRaisesRegex(ValueError, "7-Zip"):
            archivers.native_writer(".7z", "WinRAR.exe", [])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_discovery_and_gui_shortcuts(self):
        for name in ("7z.exe", "WinRAR.exe", "bz.exe"):
            (self.folder / name).touch()
        with patch.dict(os.environ, {"ZIPLOCK_TOOL": str(self.folder / "7zFM.exe"),
                                     "ZIPLOCK_BZ": str(self.folder / "bz.exe")}):
            tools = archivers.discover_tools()
            self.assertEqual(tools[:2], [str(self.folder / exe) for exe in ("7z.exe", "bz.exe")])
        self.assertEqual(archivers.resolve_tool(self.folder / "rar.exe"), str(self.folder / "WinRAR.exe"))
        with self.assertRaises(ValueError):
            archivers.resolve_tool(self.folder / "unknown.exe")

    def test_error_codes_are_tool_specific(self):
        for name, code, text in (("7z.exe", 255, "Enter password (will not be echoed):"),
                                 ("7zz.exe", 2, "Wrong password?"), ("WinRAR.exe", 11, ""),
                                 ("bz.exe", 15, "")):
            with self.subTest(name=name):
                self.assertEqual(archivers.read_error(name, code, text), "password")
        self.assertEqual(archivers.read_error("WinRAR.exe", 15, ""), "failed")
        self.assertEqual(archivers.read_error("WinRAR.exe", 0, ""), "")
        self.assertEqual(archivers.read_error("bz.exe", 0, ""), "failed")

    def test_winrar_empty_result_keeps_source(self):
        src = self.folder / "hidden.7z"
        src.write_bytes(b"protected")
        opts = ziplock.JobOptions(password="new", tool_path="WinRAR.exe", output_format="zip")
        with patch("ziplock.run_cmd", return_value=(0, "")):
            for enabled, expected in [(False, "skip"), (True, "error")]:
                opts.allow_encrypted_source = enabled
                status, _ = ziplock.process_one(src, opts, 1, lambda m: None, threading.Event())
                self.assertEqual(status, expected)
                self.assertEqual(src.read_bytes(), b"protected")
                self.assertFalse(src.with_suffix(".zip").exists())

    def test_ae2_after_timestamp(self):
        timestamp = b"\x0a\x00\x04\x00\x00\x00\x00\x00"
        aes = b"\x01\x99\x07\x00\x02\x00AE\x03\x08\x00"
        (self.folder / "a.txt").write_bytes(b"ok")
        entry = ("a.txt", 2, 0, 1, timestamp + aes)
        ziplock.verify_extracted(self.folder, [entry], print)
        with self.assertRaisesRegex(RuntimeError, "CRC"):
            ziplock.verify_extracted(self.folder, [("a.txt", 2, 0, 1, timestamp)], print)

    def test_installed_tools(self):
        tools = archivers.discover_tools()
        if not tools:
            self.skipTest("需要至少一种受支持的压缩软件")
        src = self.folder / "测试 archive.zip"
        with zipfile.ZipFile(src, "w") as archive:
            archive.writestr("中文目录/hello world.txt", b"hello")
        for index, tool in enumerate(tools):
            with self.subTest(tool=tool):
                output = self.folder / str(index)
                opts = ziplock.JobOptions(password="Test password!", tool_path=tool,
                                          replace_original=False, output_dir=str(output))
                status, note = ziplock.process_one(src, opts, 1, lambda m: None, threading.Event(), True)
                self.assertEqual(status, "done", note)
                with zipfile.ZipFile(output / src.name) as archive:
                    info, = [i for i in archive.infolist() if not i.is_dir()]
                    self.assertEqual(ziplock.zip_entry_name(info), "中文目录/hello world.txt")
                    self.assertTrue(info.flag_bits & 1)
                    self.assertEqual(archive.read(info, pwd=opts.password.encode()), b"hello")


if __name__ == "__main__":
    unittest.main()
