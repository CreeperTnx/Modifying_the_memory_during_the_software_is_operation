import ctypes
import os
import struct
import sys
import tkinter as tk
from dataclasses import dataclass
from tkinter import messagebox, ttk


class IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


@dataclass(frozen=True)
class MemoryMapping:
    start: int
    end: int
    permissions: str
    path: str

    @property
    def label(self):
        location = self.path or "[匿名映射]"
        return f"0x{self.start:X}-0x{self.end:X}  {self.permissions}  {location}"


class ProcessMemory:
    def __init__(self):
        if not sys.platform.startswith("linux"):
            raise RuntimeError("当前后端仅支持 Linux。")
        self.libc = ctypes.CDLL(None, use_errno=True)
        signature = [
            ctypes.c_int,
            ctypes.POINTER(IOVec),
            ctypes.c_ulong,
            ctypes.POINTER(IOVec),
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        self.libc.process_vm_readv.argtypes = signature
        self.libc.process_vm_readv.restype = ctypes.c_ssize_t
        self.libc.process_vm_writev.argtypes = signature
        self.libc.process_vm_writev.restype = ctypes.c_ssize_t

    @staticmethod
    def list_processes():
        processes = []
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == os.getpid():
                continue
            try:
                if os.stat(entry.path).st_uid != os.getuid():
                    continue
                with open(f"/proc/{pid}/comm", encoding="utf-8") as file:
                    name = file.read().strip()
                with open(f"/proc/{pid}/cmdline", "rb") as file:
                    command = " ".join(file.read().replace(b"\0", b" ").decode(errors="replace").split())
                processes.append((pid, name, command or f"[{name}]"))
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
        return sorted(processes)

    @staticmethod
    def list_mappings(pid):
        mappings = []
        with open(f"/proc/{pid}/maps", encoding="utf-8") as file:
            for line in file:
                parts = line.rstrip().split(None, 5)
                if len(parts) < 5 or "r" not in parts[1]:
                    continue
                start_text, end_text = parts[0].split("-", 1)
                mappings.append(
                    MemoryMapping(
                        start=int(start_text, 16),
                        end=int(end_text, 16),
                        permissions=parts[1],
                        path=parts[5] if len(parts) == 6 else "",
                    )
                )
        return mappings

    def _validate_range(self, pid, address, size, write=False):
        if address <= 0 or size <= 0:
            raise ValueError("地址和长度必须大于零。")
        for mapping in self.list_mappings(pid):
            if mapping.start <= address and address + size <= mapping.end:
                if write and "w" not in mapping.permissions:
                    raise PermissionError("目标内存映射不可写，请选择具有 w 权限的映射。")
                return
        raise ValueError("地址不在目标进程的有效可读映射中，或读取范围跨越了映射边界。")

    @staticmethod
    def _raise_system_error(operation, pid):
        error_number = ctypes.get_errno()
        detail = os.strerror(error_number)
        if error_number in (1, 13):
            detail += "；系统拒绝了进程内存访问，请确认目标属于你且调试权限允许此操作"
        raise OSError(error_number, f"{operation} PID {pid} 失败：{detail}")

    def read(self, pid, address, size=4):
        self._validate_range(pid, address, size)
        buffer = ctypes.create_string_buffer(size)
        local = IOVec(ctypes.cast(buffer, ctypes.c_void_p), size)
        remote = IOVec(ctypes.c_void_p(address), size)
        result = self.libc.process_vm_readv(
            pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
        )
        if result < 0:
            self._raise_system_error("读取", pid)
        if result != size:
            raise OSError(f"读取不完整：请求 {size} 字节，实际读取 {result} 字节。")
        return buffer.raw[:size]

    def write(self, pid, address, data):
        self._validate_range(pid, address, len(data), write=True)
        buffer = ctypes.create_string_buffer(data, len(data))
        local = IOVec(ctypes.cast(buffer, ctypes.c_void_p), len(data))
        remote = IOVec(ctypes.c_void_p(address), len(data))
        result = self.libc.process_vm_writev(
            pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
        )
        if result < 0:
            self._raise_system_error("写入", pid)
        if result != len(data):
            raise OSError(f"写入不完整：请求 {len(data)} 字节，实际写入 {result} 字节。")

    def read_int32(self, pid, address):
        return struct.unpack("<i", self.read(pid, address, 4))[0]

    def write_int32(self, pid, address, value):
        if not -(2**31) <= value < 2**31:
            raise ValueError("数值必须位于 Int32 范围内。")
        self.write(pid, address, struct.pack("<i", value))


class MemoryEditorApp:
    def __init__(self, root):
        self.root = root
        self.memory = ProcessMemory()
        self.mapping_by_label = {}

        root.title("Linux 进程内存编辑器")
        root.geometry("1020x720")
        root.minsize(900, 650)
        root.configure(bg="#0b1220")
        self.configure_styles()

        container = ttk.Frame(root, padding=26)
        container.pack(fill="both", expand=True)
        ttk.Label(container, text="Linux 进程内存编辑器", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="选择你有权访问的目标进程和内存映射，再按小端序 Int32 读取或写入 4 字节。",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(5, 18))

        process_tools = ttk.Frame(container)
        process_tools.pack(fill="x", pady=(0, 10))
        ttk.Label(process_tools, text="筛选进程").pack(side="left", padx=(0, 10))
        self.filter_var = tk.StringVar()
        filter_entry = ttk.Entry(process_tools, textvariable=self.filter_var, width=35)
        filter_entry.pack(side="left", fill="x", expand=True)
        filter_entry.bind("<KeyRelease>", lambda _event: self.refresh_processes())
        ttk.Button(process_tools, text="刷新进程", style="Reset.TButton", command=self.refresh_processes).pack(
            side="left", padx=(10, 0)
        )

        tree_frame = ttk.Frame(container)
        tree_frame.pack(fill="both", expand=True)
        self.process_tree = ttk.Treeview(
            tree_frame,
            columns=("pid", "command"),
            show="tree headings",
            height=7,
            selectmode="browse",
        )
        self.process_tree.heading("#0", text="进程名")
        self.process_tree.heading("pid", text="PID")
        self.process_tree.heading("command", text="命令行")
        self.process_tree.column("#0", width=170, anchor="w", stretch=False)
        self.process_tree.column("pid", width=90, anchor="center", stretch=False)
        self.process_tree.column("command", width=650, anchor="w")
        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.process_tree.yview)
        self.process_tree.configure(yscrollcommand=scrollbar.set)
        self.process_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.process_tree.bind("<<TreeviewSelect>>", self.on_process_select)

        mapping_tools = ttk.Frame(container, padding=(0, 18, 0, 0))
        mapping_tools.pack(fill="x")
        ttk.Label(mapping_tools, text="内存映射").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.mapping_var = tk.StringVar()
        self.mapping_box = ttk.Combobox(
            mapping_tools,
            textvariable=self.mapping_var,
            state="readonly",
            font=("Monospace", 10),
        )
        self.mapping_box.grid(row=0, column=1, sticky="ew")
        self.mapping_box.bind("<<ComboboxSelected>>", self.on_mapping_select)
        self.writable_only_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            mapping_tools,
            text="仅可写映射",
            variable=self.writable_only_var,
            command=self.load_mappings,
            style="TCheckbutton",
        ).grid(row=0, column=2, padx=(10, 0))
        mapping_tools.columnconfigure(1, weight=1)

        editor = ttk.Frame(container, padding=(0, 18, 0, 0))
        editor.pack(fill="x")
        ttk.Label(editor, text="地址（十六进制）").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.address_var = tk.StringVar()
        address_entry = ttk.Entry(editor, textvariable=self.address_var, font=("Monospace", 12))
        address_entry.grid(row=0, column=1, sticky="ew")
        ttk.Button(editor, text="读取 Int32", style="Reset.TButton", command=self.read_selected).grid(
            row=0, column=2, padx=(10, 0)
        )
        editor.columnconfigure(1, weight=1)

        ttk.Label(editor, text="新数值").grid(row=1, column=0, sticky="w", padx=(0, 10), pady=(12, 0))
        self.value_var = tk.StringVar()
        value_entry = ttk.Entry(editor, textvariable=self.value_var, font=("Monospace", 12))
        value_entry.grid(row=1, column=1, sticky="ew", pady=(12, 0))
        value_entry.bind("<Return>", lambda _event: self.write_selected())
        ttk.Button(editor, text="写入 Int32", style="Write.TButton", command=self.write_selected).grid(
            row=1, column=2, padx=(10, 0), pady=(12, 0)
        )

        self.result_var = tk.StringVar(value="尚未读取")
        ttk.Label(container, textvariable=self.result_var, style="Accent.TLabel", wraplength=940).pack(
            anchor="w", pady=(20, 8)
        )
        self.status_var = tk.StringVar(value="请选择目标进程。操作系统仍会执行 ptrace/UID 权限检查。")
        ttk.Label(container, textvariable=self.status_var, style="Sub.TLabel", wraplength=940).pack(anchor="w")
        ttk.Label(
            container,
            text="警告：写入错误地址或数值可能导致目标进程崩溃；请只修改你拥有并获准调试的进程。",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(8, 0))

        self.refresh_processes()

    @staticmethod
    def configure_styles():
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#0b1220")
        style.configure("TLabel", background="#0b1220", foreground="#d9e6f5", font=("Sans", 11))
        style.configure("TCheckbutton", background="#0b1220", foreground="#a9bad0")
        style.configure("Title.TLabel", font=("Sans", 24, "bold"), foreground="#f3f7fb")
        style.configure("Sub.TLabel", foreground="#8296b1", font=("Sans", 10))
        style.configure("Accent.TLabel", foreground="#63e6be", font=("Monospace", 11, "bold"))
        style.configure(
            "Treeview",
            background="#111e31",
            fieldbackground="#111e31",
            foreground="#d9e6f5",
            rowheight=30,
            font=("Sans", 10),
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
        style.configure(
            "TEntry",
            fieldbackground="#111e31",
            foreground="#f3f7fb",
            insertcolor="#ffffff",
            bordercolor="#2a405d",
            padding=9,
        )
        style.configure(
            "TCombobox",
            fieldbackground="#111e31",
            background="#223750",
            foreground="#f3f7fb",
            arrowcolor="#d9e6f5",
            bordercolor="#2a405d",
            padding=8,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#111e31")],
            foreground=[("readonly", "#f3f7fb")],
            background=[("readonly", "#223750")],
        )
        style.configure("TButton", font=("Sans", 10, "bold"), padding=10, borderwidth=0)
        style.configure("Write.TButton", background="#63e6be", foreground="#06251f")
        style.map("Write.TButton", background=[("active", "#8cebd0")])
        style.configure("Reset.TButton", background="#223750", foreground="#d9e6f5")
        style.map("Reset.TButton", background=[("active", "#304b69")])

    def refresh_processes(self):
        selected = self.process_tree.selection()
        selected_pid = selected[0] if selected else None
        self.process_tree.delete(*self.process_tree.get_children())
        query = self.filter_var.get().strip().casefold()
        for pid, name, command in self.memory.list_processes():
            if query and query not in name.casefold() and query not in command.casefold() and query not in str(pid):
                continue
            self.process_tree.insert("", "end", iid=str(pid), text=name, values=(pid, command))
        if selected_pid and self.process_tree.exists(selected_pid):
            self.process_tree.selection_set(selected_pid)
            self.process_tree.focus(selected_pid)

    def selected_pid(self):
        selected = self.process_tree.selection()
        if not selected:
            raise ValueError("请先在列表中选择一个目标进程。")
        return int(selected[0])

    def selected_address(self):
        try:
            address = int(self.address_var.get().strip(), 0)
        except ValueError as error:
            raise ValueError("请输入有效地址，例如 0x7F2A1000。") from error
        if address <= 0:
            raise ValueError("地址必须大于零。")
        return address

    def on_process_select(self, _event=None):
        if not self.process_tree.selection():
            return
        try:
            pid = self.selected_pid()
            self.load_mappings()
            self.result_var.set("尚未读取")
            self.status_var.set(f"已选择 PID {pid}；请选择映射并确认目标地址。")
        except (OSError, ValueError) as error:
            self.show_error(error)

    def load_mappings(self):
        try:
            pid = self.selected_pid()
        except ValueError:
            return
        try:
            writable_only = self.writable_only_var.get()
            mappings = [
                mapping
                for mapping in self.memory.list_mappings(pid)
                if not writable_only or "w" in mapping.permissions
            ]
            self.mapping_by_label = {mapping.label: mapping for mapping in mappings}
            labels = list(self.mapping_by_label)
            self.mapping_box.configure(values=labels)
            self.mapping_var.set("")
            if labels:
                self.mapping_box.current(0)
                self.on_mapping_select()
            else:
                self.address_var.set("")
        except (OSError, ValueError) as error:
            self.show_error(error)

    def on_mapping_select(self, _event=None):
        mapping = self.mapping_by_label.get(self.mapping_var.get())
        if mapping:
            self.address_var.set(f"0x{mapping.start:X}")

    def show_result(self, pid, address, value, raw):
        byte_text = " ".join(f"{byte:02X}" for byte in raw)
        self.result_var.set(
            f"PID {pid}    地址 0x{address:X}    Int32 {value}    字节 {byte_text}"
        )

    def read_selected(self):
        try:
            pid = self.selected_pid()
            address = self.selected_address()
            raw = self.memory.read(pid, address, 4)
            value = struct.unpack("<i", raw)[0]
            self.value_var.set(str(value))
            self.show_result(pid, address, value, raw)
            self.status_var.set("读取成功。")
        except (OSError, ValueError) as error:
            self.show_error(error)

    def write_selected(self):
        try:
            pid = self.selected_pid()
            address = self.selected_address()
            try:
                value = int(self.value_var.get().strip(), 0)
            except ValueError as error:
                raise ValueError("请输入十进制整数，或带 0x 前缀的十六进制 Int32。") from error
            self.memory.write_int32(pid, address, value)
            raw = self.memory.read(pid, address, 4)
            actual = struct.unpack("<i", raw)[0]
            self.show_result(pid, address, actual, raw)
            self.status_var.set(f"写入成功：PID {pid} 的 0x{address:X} 已变为 {actual}。")
        except (OSError, ValueError) as error:
            self.show_error(error)

    @staticmethod
    def show_error(error):
        messagebox.showerror("操作失败", str(error))


def main():
    try:
        root = tk.Tk()
        MemoryEditorApp(root)
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
