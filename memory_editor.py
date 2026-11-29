import ctypes
import tkinter as tk
from tkinter import messagebox, ttk


class DemoMemory(ctypes.Structure):
    _fields_ = [
        ("coins", ctypes.c_int32),
        ("health", ctypes.c_int32),
        ("score", ctypes.c_int32),
        ("level", ctypes.c_int32),
    ]


class MemoryStore:
    fields = (
        ("金币", "coins"),
        ("生命值", "health"),
        ("分数", "score"),
        ("等级", "level"),
    )

    def __init__(self):
        self.data = DemoMemory(100, 80, 0, 1)

    def address(self, field_name):
        return ctypes.addressof(self.data) + getattr(DemoMemory, field_name).offset

    def read(self, field_name):
        return ctypes.c_int32.from_address(self.address(field_name)).value

    def write(self, field_name, value):
        ctypes.c_int32.from_address(self.address(field_name)).value = value

    def hex_bytes(self, field_name):
        address = self.address(field_name)
        raw = ctypes.string_at(address, ctypes.sizeof(ctypes.c_int32))
        return " ".join(f"{byte:02X}" for byte in raw)


class MemoryEditorApp:
    def __init__(self, root):
        self.root = root
        self.memory = MemoryStore()
        self.selected_field = "coins"

        root.title("原生内存修改器")
        root.geometry("780x560")
        root.minsize(680, 500)
        root.configure(bg="#0b1220")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#0b1220")
        style.configure("TLabel", background="#0b1220", foreground="#d9e6f5", font=("Sans", 11))
        style.configure("Title.TLabel", font=("Sans", 24, "bold"), foreground="#f3f7fb")
        style.configure("Sub.TLabel", foreground="#8296b1", font=("Sans", 10))
        style.configure("Accent.TLabel", foreground="#63e6be", font=("Sans", 11, "bold"))
        style.configure(
            "Treeview",
            background="#111e31",
            fieldbackground="#111e31",
            foreground="#d9e6f5",
            rowheight=38,
            font=("Monospace", 11),
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#1a2b43",
            foreground="#a9bad0",
            font=("Sans", 10, "bold"),
            relief="flat",
        )
        style.map("Treeview", background=[("selected", "#17594f")], foreground=[("selected", "#ffffff")])
        style.configure("TButton", font=("Sans", 11, "bold"), padding=12, borderwidth=0)
        style.configure("Write.TButton", background="#63e6be", foreground="#06251f")
        style.map("Write.TButton", background=[("active", "#8cebd0")])
        style.configure("Reset.TButton", background="#223750", foreground="#d9e6f5")
        style.map("Reset.TButton", background=[("active", "#304b69")])

        container = ttk.Frame(root, padding=28)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text="原生内存修改器", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="选择一行，输入新的 32 位整数，然后直接写入该变量的真实内存地址。",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(6, 22))

        columns = ("address", "value", "bytes")
        self.tree = ttk.Treeview(container, columns=columns, show="tree headings", height=6, selectmode="browse")
        self.tree.heading("#0", text="变量")
        self.tree.heading("address", text="内存地址")
        self.tree.heading("value", text="当前值")
        self.tree.heading("bytes", text="原始字节（小端序）")
        self.tree.column("#0", width=120, anchor="w")
        self.tree.column("address", width=190, anchor="center")
        self.tree.column("value", width=110, anchor="center")
        self.tree.column("bytes", width=220, anchor="center")
        self.tree.pack(fill="x")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        editor = ttk.Frame(container, padding=(0, 24, 0, 0))
        editor.pack(fill="x")
        ttk.Label(editor, text="新数值").grid(row=0, column=0, sticky="w", padx=(0, 12))

        self.value_var = tk.StringVar(value="888")
        self.entry = tk.Entry(
            editor,
            textvariable=self.value_var,
            font=("Monospace", 13),
            bg="#111e31",
            fg="#f3f7fb",
            insertbackground="#ffffff",
            selectbackground="#286c60",
            relief="flat",
            highlightthickness=1,
            highlightbackground="#2a405d",
            highlightcolor="#63e6be",
        )
        self.entry.grid(row=0, column=1, sticky="ew", ipady=10)
        self.entry.bind("<Return>", lambda _event: self.write_selected())
        ttk.Button(editor, text="写入选中内存", style="Write.TButton", command=self.write_selected).grid(
            row=0, column=2, padx=(12, 8)
        )
        ttk.Button(editor, text="恢复初始值", style="Reset.TButton", command=self.reset_all).grid(row=0, column=3)
        editor.columnconfigure(1, weight=1)

        self.detail_var = tk.StringVar()
        ttk.Label(container, textvariable=self.detail_var, style="Accent.TLabel", wraplength=680).pack(
            anchor="w", pady=(24, 8)
        )
        self.status_var = tk.StringVar(value="就绪：所有读写仅发生在本软件自身的演示内存中。")
        ttk.Label(container, textvariable=self.status_var, style="Sub.TLabel", wraplength=680).pack(anchor="w")

        self.refresh_table()
        self.tree.selection_set("coins")
        self.tree.focus("coins")
        self.update_detail()

    def refresh_table(self):
        for label, field_name in self.memory.fields:
            values = (
                f"0x{self.memory.address(field_name):012X}",
                self.memory.read(field_name),
                self.memory.hex_bytes(field_name),
            )
            if self.tree.exists(field_name):
                self.tree.item(field_name, text=label, values=values)
            else:
                self.tree.insert("", "end", iid=field_name, text=label, values=values)

    def on_select(self, _event=None):
        selection = self.tree.selection()
        if selection:
            self.selected_field = selection[0]
            self.value_var.set(str(self.memory.read(self.selected_field)))
            self.update_detail()

    def selected_label(self):
        return next(label for label, field_name in self.memory.fields if field_name == self.selected_field)

    def update_detail(self):
        label = self.selected_label()
        address = self.memory.address(self.selected_field)
        self.detail_var.set(f"已选择：{label}    地址：0x{address:X}    当前值：{self.memory.read(self.selected_field)}")

    def write_selected(self):
        try:
            value = int(self.value_var.get().strip(), 0)
            if not -(2**31) <= value < 2**31:
                raise ValueError
        except ValueError:
            messagebox.showerror("数值无效", "请输入 -2147483648 到 2147483647 之间的整数。")
            return

        self.memory.write(self.selected_field, value)
        actual = self.memory.read(self.selected_field)
        self.refresh_table()
        self.update_detail()
        self.status_var.set(
            f"写入成功：{self.selected_label()} 的内存已变为 {actual}，字节为 {self.memory.hex_bytes(self.selected_field)}。"
        )

    def reset_all(self):
        for value, (_label, field_name) in zip((100, 80, 0, 1), self.memory.fields):
            self.memory.write(field_name, value)
        self.refresh_table()
        self.value_var.set(str(self.memory.read(self.selected_field)))
        self.update_detail()
        self.status_var.set("已恢复：金币 100，生命值 80，分数 0，等级 1。")


def main():
    root = tk.Tk()
    MemoryEditorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
