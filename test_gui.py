"""Windows 图形界面测试。仅使用临时文件，不调用压缩程序。"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ziplock


@unittest.skipUnless(sys.platform == "win32" and ziplock.tk, "需要 Windows 和 Tk")
class QueueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ziplock.tk.Tk()
        cls.addClassCleanup(cls.root.destroy)
        cls.gui = ziplock.ZipLockGUI(cls.root)
        cls.root.update()

    def setUp(self):
        self.gui.clear_files()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name, "新建 文件夹")
        self.folder.mkdir()
        self.archive = self.folder / "资料 {一} 01.ZIP"
        self.archive.touch()

    def enter(self):
        # 通过 tkdnd 的 Windows OLE 事件入口验证 Tk 绑定和返回的拖放动作。
        return self.root.tk.call("tkdnd::olednd::HandleDragEnter", self.gui.window._w,
                                 ("CF_HDROP",), ("copy", "move"), (), 100, 200, ("15",))

    def drop(self, *paths):
        self.assertEqual(self.enter(), "copy")
        self.assertTrue(self.gui.drop_area.dragging)
        result = self.root.tk.call("tkdnd::olednd::HandleDrop", self.gui.window._w,
                                   (), 100, 200, "CF_HDROP", tuple(p.as_posix() for p in paths))
        self.assertEqual(result, "copy")
        self.assertFalse(self.gui.drop_area.dragging)
        self.root.update()

    def test_drop_and_append(self):
        nested = self.folder / "下级"
        nested.mkdir()
        rar = nested / "图片.rar"
        rar.touch()
        ignored = self.folder / "_ziplock_tmp_x"
        ignored.mkdir()
        (ignored / "packed.zip").touch()
        txt = self.folder / "说明.txt"
        txt.touch()
        self.drop(self.archive, txt, self.folder)
        self.assertEqual(self.gui.files, [str(self.archive), str(rar)])
        self.assertFalse(self.gui.drop_area.winfo_ismapped())
        more = self.folder / "更多.7z"
        more.touch()
        self.drop(more, self.archive.with_suffix(".zip"))
        self.assertEqual(self.gui.files, [str(self.archive), str(rar), str(more)])
        self.assertEqual(len(self.gui.tree.get_children()), 3)
        self.gui.tree.selection_set(self.gui.tree.get_children()[0])
        self.gui.remove_selected()
        self.gui._add_paths([self.archive.as_posix()])
        self.assertEqual(self.gui.files[-1], str(self.archive))
        self.gui.clear_files()
        self.root.update()
        self.assertTrue(self.gui.drop_area.winfo_ismapped())

    def test_leave_and_busy(self):
        self.drop(self.archive)
        self.assertEqual(self.enter(), "copy")
        self.root.tk.call("tkdnd::olednd::HandleDragLeave", self.gui.window._w)
        self.root.update()
        self.assertFalse(self.gui.drop_area.winfo_ismapped())
        with patch.object(self.gui, "runner", object()):
            self.assertEqual(self.enter(), "refuse_drop")
            self.root.tk.call("tkdnd::olednd::HandleDragLeave", self.gui.window._w)
            self.gui.clear_files()
            self.assertEqual(self.gui.files, [str(self.archive)])

    def test_small_window(self):
        self.root.geometry("%dx%d" % self.root.minsize())
        self.gui.mode_var.set(0)
        self.gui._toggle_mode()
        self.gui.enc_src_var.set(True)
        self.gui._toggle_source()
        self.root.update()
        entry = self.gui.src_pwd_entry
        self.assertTrue(entry.winfo_ismapped())
        self.assertGreaterEqual(entry.winfo_height(), entry.winfo_reqheight())
        self.assertLess(entry.winfo_rooty() + entry.winfo_height(), self.gui.start_btn.winfo_rooty())

    def test_output_format(self):
        src = self.folder / "文件.7z"
        src.touch()
        self.drop(src)
        self.assertEqual(self.gui.format_var.get(), "original")
        buttons = self.gui.zip_choices.winfo_children()
        self.assertTrue(all(b.instate(["disabled"]) for b in buttons))
        self.gui.format_var.set("zip")
        self.gui._toggle_format()
        self.assertTrue(all(not b.instate(["disabled"]) for b in buttons))
        self.gui.format_var.set("original")
        self.drop(self.archive)
        self.assertTrue(all(not b.instate(["disabled"]) for b in buttons))


if __name__ == "__main__":
    unittest.main()
