"""加密源包的队列状态、输出命名和 Bandizip 端到端测试。"""
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import ziplock


class SourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.opts = ziplock.JobOptions(
            password="new-zip-42", source_password="source secret", allow_encrypted_source=True,
            tool_path="bz.exe", replace_original=False, output_dir=str(self.folder / "output"))
        self.logs = []

    def process(self, src):
        return ziplock.process_one(str(src), self.opts, 1, self.logs.append, threading.Event())

    def test_password_used_for_both_test_and_extract(self):
        for suffix in (".RAR", ".7z"):
            with self.subTest(suffix=suffix), patch("ziplock.run_cmd") as run:
                src = self.folder / ("文件" + suffix)
                src.write_bytes(b"source")
                run.side_effect = [(0, "All OK"), (14, "Invalid password")]
                status, note = self.process(src)
                self.assertEqual(status, "error")
                self.assertIn("源密码", note)
                self.assertNotIn(self.opts.source_password, note)
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual([cmd[1] for cmd in commands], ["t", "x"])
                for cmd in commands:
                    self.assertIn("-p:" + self.opts.source_password, cmd)
                    self.assertIn("-y", cmd)
                    self.assertNotIn("-p:" + self.opts.password, cmd)
                self.assertEqual(src.read_bytes(), b"source")
                self.assertFalse(list(self.folder.glob("_ziplock_tmp_*")))

    def test_skip_wrong_password_and_damage(self):
        self.opts.replace_original = True
        for ext, code, text in (("rar", 15, "Password required"), ("7z", 14, "Invalid password")):
            src = self.folder / ("file." + ext)
            src.write_bytes(b"unchanged")
            for enabled, expected in ((False, "skip"), (True, "error")):
                self.opts.allow_encrypted_source = enabled
                with patch("ziplock.run_cmd", return_value=(code, text)) as run:
                    self.assertEqual(self.process(src)[0], expected)
                    run.assert_called_once()
                    if not enabled:
                        self.assertNotIn("-p:" + self.opts.source_password, run.call_args.args[0])
            self.opts.allow_encrypted_source = False
            for result in ((17, "Unknown archive"), (0, "Error - CRC error\r\nAll OK")):
                with patch("ziplock.run_cmd", return_value=result):
                    self.assertEqual(self.process(src)[0], "error")
            self.assertEqual(src.read_bytes(), b"unchanged")
            self.assertFalse(src.with_suffix(".zip").exists())

    def test_replace_does_not_clobber_existing_zip(self):
        src = self.folder / "backup.rar"
        src.write_bytes(b"original")
        collision = src.with_suffix(".zip")
        collision.write_bytes(b"keep")
        packed = self.folder / "packed.zip"
        packed.write_bytes(b"verified")
        self.opts.replace_original = True
        with patch("ziplock.os.rename", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                ziplock.save_verified_zip(str(src), str(packed), self.opts)
        self.assertEqual(src.read_bytes(), b"original")
        ziplock.save_verified_zip(str(src), str(packed), self.opts)
        self.assertFalse(src.exists())
        self.assertEqual(collision.read_bytes(), b"keep")
        self.assertEqual((self.folder / "backup_加密1.zip").read_bytes(), b"verified")

    @unittest.skipUnless(ziplock.find_bandizip(), "需要 Bandizip")
    def test_encrypted_7z_to_zip(self):
        self.opts.tool_path = ziplock.find_bandizip()
        src = self.folder / "测试 archive.7z"
        data = self.folder / "中文 文件.txt"
        data.write_bytes(b"test contents")
        rc, out = ziplock.run_cmd([self.opts.tool_path, "c", "-y", "-p:" + self.opts.source_password,
                                   str(src), data.name], cwd=self.folder, timeout=15)
        self.assertEqual(rc, 0, out)
        before = src.read_bytes()
        self.opts.allow_encrypted_source = False
        self.assertEqual(self.process(src)[0], "skip")
        self.opts.allow_encrypted_source = True
        self.opts.source_password = "incorrect"
        self.assertEqual(self.process(src)[0], "error")
        self.assertFalse(Path(self.opts.output_dir).exists())
        self.opts.source_password = "source secret"
        status, note = self.process(src)
        self.assertEqual(status, "done", note)
        self.assertEqual(src.read_bytes(), before)
        output = Path(self.opts.output_dir) / "测试 archive.zip"
        with zipfile.ZipFile(output) as archive:
            info, = archive.infolist()
            self.assertTrue(info.flag_bits & 1)
            self.assertEqual(ziplock.zip_entry_name(info), data.name)
            self.assertEqual(archive.read(info, pwd=self.opts.password.encode()), data.read_bytes())
        self.assertNotIn(self.opts.source_password, "\n".join(self.logs))


if __name__ == "__main__":
    unittest.main()
