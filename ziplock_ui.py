"""ZipLock 窗口的主题、控件和拖放提示。"""
import tkinter as tk
from tkinter import ttk

BG = "#f3f6fb"
WHITE = "#ffffff"
INK = "#17243d"
MUTED = "#61718b"
LINE = "#dfe5ef"
BLUE = "#365fea"
TINT = "#edf2ff"
GREEN = "#108462"
RED = "#c43b43"


class Theme:
    def __init__(self, root):
        # 将字号和间距按同一比例缩放，小屏幕上为任务栏、标题栏留出空间。
        self.scale = min(root.winfo_fpixels("1i") / 96,
                         root.winfo_screenwidth() / 920, (root.winfo_screenheight() - 90) / 660)
        p = self.px
        self.images = []
        style = self.style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=self.font(14), background=WHITE, foreground=INK)
        style.configure("TCheckbutton", padding=0)
        style.map("TCheckbutton", background=[("active", WHITE)], foreground=[("active", BLUE)])
        self.checkbox()
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Treeview", rowheight=p(37), background=WHITE, fieldbackground=WHITE,
                        borderwidth=0, font=self.font(13))
        style.map("Treeview", background=[("selected", "#dce7ff")], foreground=[("selected", INK)])
        style.configure("Treeview.Heading", font=self.font(13, True), foreground=MUTED, relief="flat",
                        background=BG, borderwidth=0, padding=(p(8), p(7)))
        style.configure("Horizontal.TProgressbar", troughcolor="#e6ebf5", background=BLUE,
                        lightcolor=BLUE, darkcolor=BLUE, bordercolor="#e6ebf5",
                        borderwidth=0, thickness=p(7), arrowsize=p(6))
        style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"sticky": "nswe"})]})])
        style.configure("Vertical.TScrollbar", background=LINE, troughcolor=WHITE,
                        lightcolor=LINE, darkcolor=LINE, bordercolor=WHITE, arrowsize=p(8), gripcount=0)

        self.surface("Card", WHITE, LINE, BG, 14)
        self.surface("Brand", BLUE, BLUE, WHITE, 10)
        self.surface("Badge", TINT, TINT, WHITE, 9)
        self.surface("Field", WHITE, "#ccd6e5", WHITE, 7, [("focus", WHITE, BLUE)])
        style.layout("Field.TEntry", [("Field", {"sticky": "nswe", "children": [
            ("Entry.padding", {"sticky": "nswe", "children": [
                ("Entry.textarea", {"sticky": "nswe"})]})]})])
        style.configure("Field.TEntry", padding=(p(11), p(8)), fieldbackground=WHITE)
        self.button("Primary", BLUE, BLUE, WHITE, "#254bd3", (24, 11))
        self.button("Add", TINT, TINT, BLUE, "#dfe8ff", (14, 8))
        self.button("Outline", WHITE, LINE, INK, BG, (14, 8))
        self.button("Quiet", WHITE, WHITE, MUTED, BG, (8, 6))
        self.button("Cancel", WHITE, "#f1cbd0", RED, "#fff0f0", (20, 11))
        self.surface("Choice", WHITE, LINE, WHITE, 7, [
            ("disabled", BG, LINE),
            ("focus selected", TINT, BLUE), ("focus", BG, BLUE),
            ("selected", TINT, "#95adff"), ("active", BG, LINE)])
        style.layout("Choice.TRadiobutton", [("Choice", {"sticky": "nswe", "children": [
            ("Radiobutton.padding", {"sticky": "nswe", "children": [
                ("Radiobutton.label", {"sticky": ""})]})]})])
        style.configure("Choice.TRadiobutton", padding=p(8), foreground=MUTED, font=self.font(14, True))
        style.map("Choice.TRadiobutton", foreground=[("disabled", "#8998ad"), ("selected", BLUE)])

    def px(self, n):
        return round(n * self.scale)

    def font(self, size, bold=False, family="Microsoft YaHei UI"):
        return (family, -self.px(size), "bold" if bold else "normal")

    def checkbox(self):
        p = self.px
        def indicator(checked):
            img = tk.PhotoImage(width=p(23), height=p(16))
            img.put(BLUE if checked else "#a8b6cb", to=(0, 0, p(16), p(16)))
            if checked:
                for x in range(p(3), p(13)):
                    y = p(10) - abs(x-p(6))
                    img.put(WHITE, to=(x, y, x+1, y+p(2)))
            else:
                img.put(WHITE, to=(1, 1, p(16)-1, p(16)-1))
            self.images.append(img)
            return img
        self.style.element_create("Tick", "image", indicator(False), ("selected", indicator(True)))
        self.style.layout("TCheckbutton", [
            ("Tick", {"side": "left", "sticky": ""}),
            ("Checkbutton.focus", {"side": "left", "children": [("Checkbutton.label", {})]})])

    def surface(self, name, fill, border, bg, radius, states=()):
        """生成可拉伸的圆角背景，保留 ttk 控件的焦点和键盘操作。"""
        r = self.px(radius)
        def tile(color, edge):
            # ttk 平铺中间区域，大卡片使用宽色块以减少绘制次数。
            span = 128 if name == "Card" else 16
            img = tk.PhotoImage(width=2*r+span, height=2*r+span)
            img.put(bg, to=(0, 0, img.width(), img.height()))
            img.put(edge, to=(0, r, img.width(), r+span))
            img.put(color, to=(1, r, img.width()-1, r+span))
            for y in range(-r, r+1):
                if not y:
                    continue
                row = y+r if y < 0 else y+r+span-1
                x = round((r*r - y*y) ** .5)
                img.put(edge, to=(r-x, row, r+x+span, row+1))
                if abs(y) < r:
                    x = round(((r-1)**2 - y*y) ** .5)
                    img.put(color, to=(r-x, row, r+x+span, row+1))
            self.images.append(img)
            return img
        variants = [(state, tile(c, b)) for state, c, b in states]
        self.style.element_create(name, "image", tile(fill, border), *variants, border=r, padding=0, sticky="nswe")
        self.style.layout(name + ".TFrame", [(name, {"sticky": "nswe"})])

    def button(self, name, color, border, fg, hover, padding):
        self.surface(name, color, border, WHITE, 7, [
            ("disabled", BG, BG), ("focus", hover, "#88a2ff"), ("active", hover, border)])
        key = name + ".TButton"
        self.style.layout(key, [(name, {"sticky": "nswe", "children": [
            ("Button.padding", {"sticky": "nswe", "children": [("Button.label", {"sticky": ""})]})]})])
        primary = name == "Primary"
        self.style.configure(key, font=self.font(15 if primary else 13, primary),
                             foreground=fg, padding=tuple(map(self.px, padding)), width=0)
        self.style.map(key, foreground=[("disabled", "#97a5ba")])

    def heading(self, parent, icon, title):
        tk.Label(parent, text=icon, fg=BLUE, bg=WHITE, font=self.font(18, family="Segoe MDL2 Assets"),
                 ).pack(side="left", padx=(0, self.px(8)))
        tk.Label(parent, text=title, fg=INK, bg=WHITE, font=self.font(17, True)).pack(side="left")


class DropArea(tk.Canvas):
    """空队列时的导入入口，拖入时也可覆盖已有列表。"""
    def __init__(self, parent, theme, command):
        super().__init__(parent, highlightthickness=0, cursor="hand2", width=1, height=1)
        self.theme = theme
        self.enabled = False
        self.dragging = False
        self.bind("<Configure>", self.draw)
        self.bind("<Button-1>", lambda e: command())

    def draw(self, event=None):
        self.delete("all")
        p = self.theme.px
        w, h = self.winfo_width(), self.winfo_height()
        self.configure(bg="#e8efff" if self.dragging else "#f7f9ff")
        self.create_rectangle(1, 1, w-2, h-2, dash=(p(6), p(5)), width=p(2),
                              outline=BLUE if self.dragging else "#bdcffb")
        x, y = w//2, h//2
        if h >= p(180):
            # 文件夹、两张纸和上传箭头
            def coords(*values):
                return [p(n) + (x if i % 2 == 0 else y-p(34)) for i, n in enumerate(values)]
            self.create_oval(*coords(-48, 34, 48, 42), fill="#dce6ff", outline="")
            self.create_polygon(*coords(-43, -28, -14, -28, -5, -20, 43, -20, 40, 30, -40, 30),
                                fill="#4871ed", outline="#4871ed", width=p(6), joinstyle="round")
            self.create_polygon(*coords(-30,-26, 23,-39, 32, 0, -21, 10), fill="#bfd2ff")
            self.create_polygon(*coords(-26,-34, 34,-27, 30, 12, -32, 6), fill=WHITE)
            self.create_polygon(*coords(-47,-9, 47,-9, 39,31, -39,31), fill="#759bff",
                                outline="#759bff", width=p(7), joinstyle="round")
            for line in [(0,22,0,1), (-10,11,0,1,10,11)]:
                self.create_line(*coords(*line), fill=WHITE, width=p(4), capstyle="round", joinstyle="round")
            for a, b, s in [(-67,-18,5), (61,-34,4), (66,19,3)]:
                self.create_polygon(*coords(a-s,b,a-1,b-1,a,b-s,a+1,b-1,a+s,b,a+1,b+1,a,b+s,a-1,b+1),
                                    fill="#86a8ff")
            y += p(36)
        else:
            y -= p(13)
        title = "拖入压缩包或文件夹" if self.enabled else "点击选择压缩包"
        if self.dragging:
            title = "松开鼠标，加入文件队列"
        self.create_text(x, y, text=title, font=self.theme.font(19, True), fill=BLUE if self.dragging else INK)
        self.create_text(x, y+p(32), text="支持 ZIP、RAR、7Z  ·  自动扫描子文件夹",
                         font=self.theme.font(14), fill=MUTED)
