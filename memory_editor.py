import ctypes
import os
import queue
import struct
import sys
import threading
import tkinter as tk
from dataclasses import dataclass
from tkinter import messagebox, ttk

try:
    import psutil
except ImportError:
    psutil = None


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

    @property
    def size(self):
        return self.end - self.start


class MemoryBackend:
    platform_name = "未知平台"

    def list_mappings(self, pid):
        raise NotImplementedError

    def _read_direct(self, pid, address, size):
        raise NotImplementedError

    def _write_direct(self, pid, address, data):
        raise NotImplementedError

    def _validate_range(self, pid, address, size, write=False):
        if address <= 0 or size <= 0:
            raise ValueError("地址和长度必须大于零。")
        for mapping in self.list_mappings(pid):
            if "r" not in mapping.permissions:
                continue
            if mapping.start <= address and address + size <= mapping.end:
                if write and "w" not in mapping.permissions:
                    raise PermissionError("目标内存映射不可写，请选择具有 w 权限的映射。")
                return
        raise ValueError("地址不在目标进程的有效可读映射中，或访问范围跨越了映射边界。")

    def read_from_mapping(self, pid, mapping, offset, size):
        if offset < 0 or size <= 0 or offset + size > mapping.size:
            raise ValueError("映射内读取范围无效。")
        return self._read_direct(pid, mapping.start + offset, size)

    def read(self, pid, address, size=4):
        self._validate_range(pid, address, size)
        return self._read_direct(pid, address, size)

    def write(self, pid, address, data):
        self._validate_range(pid, address, len(data), write=True)
        self._write_direct(pid, address, data)


class LinuxMemoryBackend(MemoryBackend):
    platform_name = "Linux"

    def __init__(self):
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

    def list_mappings(self, pid):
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

    @staticmethod
    def _raise_system_error(operation, pid):
        error_number = ctypes.get_errno()
        detail = os.strerror(error_number)
        if error_number in (1, 13):
            detail += "；系统拒绝了进程内存访问，请确认目标属于你且调试权限允许此操作"
        raise OSError(error_number, f"{operation} PID {pid} 失败：{detail}")

    def _read_direct(self, pid, address, size):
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

    def _write_direct(self, pid, address, data):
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


class MachVMRegionBasicInfo64(ctypes.Structure):
    _fields_ = [
        ("protection", ctypes.c_int),
        ("max_protection", ctypes.c_int),
        ("inheritance", ctypes.c_int),
        ("shared", ctypes.c_uint),
        ("reserved", ctypes.c_uint),
        ("offset", ctypes.c_uint64),
        ("behavior", ctypes.c_int),
        ("user_wired_count", ctypes.c_ushort),
    ]


class MacMemoryBackend(MemoryBackend):
    platform_name = "macOS"
    VM_REGION_BASIC_INFO_64 = 9
    VM_REGION_BASIC_INFO_COUNT_64 = ctypes.sizeof(MachVMRegionBasicInfo64) // ctypes.sizeof(ctypes.c_int)

    def __init__(self):
        self.libc = ctypes.CDLL(None)
        self.libc.mach_task_self.restype = ctypes.c_uint32
        self.libc.task_for_pid.argtypes = [
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self.libc.task_for_pid.restype = ctypes.c_int
        self.libc.mach_port_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        self.libc.mach_port_deallocate.restype = ctypes.c_int
        self.libc.mach_vm_read_overwrite.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint64),
        ]
        self.libc.mach_vm_read_overwrite.restype = ctypes.c_int
        self.libc.mach_vm_write.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self.libc.mach_vm_write.restype = ctypes.c_int
        self.libc.mach_vm_region.argtypes = [
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self.libc.mach_vm_region.restype = ctypes.c_int
        self.libc.mach_error_string.argtypes = [ctypes.c_int]
        self.libc.mach_error_string.restype = ctypes.c_char_p

    def _raise_mach_error(self, operation, pid, result):
        raw_message = self.libc.mach_error_string(result)
        detail = raw_message.decode(errors="replace") if raw_message else f"kern_return {result}"
        if result == 5:
            detail += "；macOS 拒绝了调试权限，SIP 保护的进程不能访问"
        raise OSError(result, f"{operation} PID {pid} 失败：{detail}")

    def _open_task(self, pid):
        task = ctypes.c_uint32()
        result = self.libc.task_for_pid(
            self.libc.mach_task_self(), pid, ctypes.byref(task)
        )
        if result != 0:
            self._raise_mach_error("获取任务端口", pid, result)
        return task.value

    def _close_task(self, task):
        self.libc.mach_port_deallocate(self.libc.mach_task_self(), task)

    def list_mappings(self, pid):
        task = self._open_task(pid)
        mappings = []
        address = 0
        try:
            while True:
                region_address = ctypes.c_uint64(address)
                region_size = ctypes.c_uint64()
                info = MachVMRegionBasicInfo64()
                info_count = ctypes.c_uint32(self.VM_REGION_BASIC_INFO_COUNT_64)
                object_name = ctypes.c_uint32()
                result = self.libc.mach_vm_region(
                    task,
                    ctypes.byref(region_address),
                    ctypes.byref(region_size),
                    self.VM_REGION_BASIC_INFO_64,
                    ctypes.byref(info),
                    ctypes.byref(info_count),
                    ctypes.byref(object_name),
                )
                if result == 1:
                    break
                if result != 0:
                    self._raise_mach_error("枚举内存映射", pid, result)
                start = region_address.value
                size = region_size.value
                if size == 0:
                    break
                protection = info.protection
                permissions = (
                    ("r" if protection & 1 else "-")
                    + ("w" if protection & 2 else "-")
                    + ("x" if protection & 4 else "-")
                )
                mappings.append(
                    MemoryMapping(start, start + size, permissions, "[Mach VM 映射]")
                )
                next_address = start + size
                if next_address <= address:
                    break
                address = next_address
        finally:
            self._close_task(task)
        return mappings

    def _read_direct(self, pid, address, size):
        task = self._open_task(pid)
        try:
            buffer = ctypes.create_string_buffer(size)
            output_size = ctypes.c_uint64()
            result = self.libc.mach_vm_read_overwrite(
                task,
                address,
                size,
                ctypes.cast(buffer, ctypes.c_void_p),
                ctypes.byref(output_size),
            )
            if result != 0:
                self._raise_mach_error("读取", pid, result)
            if output_size.value != size:
                raise OSError(f"读取不完整：请求 {size} 字节，实际读取 {output_size.value} 字节。")
            return buffer.raw[:size]
        finally:
            self._close_task(task)

    def _write_direct(self, pid, address, data):
        if len(data) > 2**32 - 1:
            raise ValueError("单次写入过大。")
        task = self._open_task(pid)
        try:
            buffer = ctypes.create_string_buffer(data, len(data))
            result = self.libc.mach_vm_write(
                task, address, ctypes.cast(buffer, ctypes.c_void_p), len(data)
            )
            if result != 0:
                self._raise_mach_error("写入", pid, result)
        finally:
            self._close_task(task)


class WindowsMemoryBackend(MemoryBackend):
    platform_name = "Windows"
    PROCESS_VM_READ = 0x0010
    PROCESS_VM_WRITE = 0x0020
    PROCESS_VM_OPERATION = 0x0008
    PROCESS_QUERY_INFORMATION = 0x0400
    MEM_COMMIT = 0x1000

    def __init__(self):
        from ctypes import wintypes

        class MemoryBasicInformation(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", wintypes.LPVOID),
                ("AllocationBase", wintypes.LPVOID),
                ("AllocationProtect", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]

        self.MemoryBasicInformation = MemoryBasicInformation
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel32.OpenProcess.restype = wintypes.HANDLE
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        self.kernel32.ReadProcessMemory.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.kernel32.ReadProcessMemory.restype = wintypes.BOOL
        self.kernel32.WriteProcessMemory.argtypes = self.kernel32.ReadProcessMemory.argtypes
        self.kernel32.WriteProcessMemory.restype = wintypes.BOOL
        self.kernel32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.POINTER(MemoryBasicInformation),
            ctypes.c_size_t,
        ]
        self.kernel32.VirtualQueryEx.restype = ctypes.c_size_t

    @staticmethod
    def _raise_windows_error(operation, pid):
        error_number = ctypes.get_last_error()
        detail = ctypes.FormatError(error_number).strip()
        if error_number == 5:
            detail += "；Windows 拒绝了访问，受保护进程不能以此方式打开"
        raise OSError(error_number, f"{operation} PID {pid} 失败：{detail}")

    def _open_process(self, pid, access, operation):
        handle = self.kernel32.OpenProcess(access, False, pid)
        if not handle:
            self._raise_windows_error(operation, pid)
        return handle

    @staticmethod
    def _permissions(protect):
        base = protect & 0xFF
        readable = base in {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
        writable = base in {0x04, 0x08, 0x40, 0x80}
        executable = base in {0x10, 0x20, 0x40, 0x80}
        return ("r" if readable else "-") + ("w" if writable else "-") + ("x" if executable else "-")

    def list_mappings(self, pid):
        handle = self._open_process(pid, self.PROCESS_QUERY_INFORMATION, "打开进程")
        mappings = []
        address = 0
        try:
            while True:
                info = self.MemoryBasicInformation()
                result = self.kernel32.VirtualQueryEx(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(info),
                    ctypes.sizeof(info),
                )
                if result == 0:
                    if not mappings:
                        self._raise_windows_error("枚举内存映射", pid)
                    break
                start = int(info.BaseAddress or 0)
                size = int(info.RegionSize)
                if size == 0:
                    break
                if info.State == self.MEM_COMMIT:
                    region_type = {0x20000: "MEM_MAPPED", 0x40000: "MEM_PRIVATE", 0x1000000: "MEM_IMAGE"}.get(
                        info.Type, "MEM_UNKNOWN"
                    )
                    mappings.append(
                        MemoryMapping(
                            start,
                            start + size,
                            self._permissions(info.Protect),
                            f"[Windows {region_type}]",
                        )
                    )
                next_address = start + size
                if next_address <= address:
                    break
                address = next_address
        finally:
            self.kernel32.CloseHandle(handle)
        return mappings

    def _read_direct(self, pid, address, size):
        handle = self._open_process(
            pid, self.PROCESS_VM_READ | self.PROCESS_QUERY_INFORMATION, "打开进程"
        )
        try:
            buffer = ctypes.create_string_buffer(size)
            actual = ctypes.c_size_t()
            success = self.kernel32.ReadProcessMemory(
                handle,
                ctypes.c_void_p(address),
                ctypes.cast(buffer, ctypes.c_void_p),
                size,
                ctypes.byref(actual),
            )
            if not success:
                self._raise_windows_error("读取", pid)
            if actual.value != size:
                raise OSError(f"读取不完整：请求 {size} 字节，实际读取 {actual.value} 字节。")
            return buffer.raw[:size]
        finally:
            self.kernel32.CloseHandle(handle)

    def _write_direct(self, pid, address, data):
        handle = self._open_process(
            pid, self.PROCESS_VM_WRITE | self.PROCESS_VM_OPERATION | self.PROCESS_QUERY_INFORMATION, "打开进程"
        )
        try:
            buffer = ctypes.create_string_buffer(data, len(data))
            actual = ctypes.c_size_t()
            success = self.kernel32.WriteProcessMemory(
                handle,
                ctypes.c_void_p(address),
                ctypes.cast(buffer, ctypes.c_void_p),
                len(data),
                ctypes.byref(actual),
            )
            if not success:
                self._raise_windows_error("写入", pid)
            if actual.value != len(data):
                raise OSError(f"写入不完整：请求 {len(data)} 字节，实际写入 {actual.value} 字节。")
        finally:
            self.kernel32.CloseHandle(handle)


class ProcessMemory:
    def __init__(self):
        if psutil is None:
            raise RuntimeError("缺少依赖 psutil，请先运行：python3 -m pip install psutil")
        if sys.platform.startswith("linux"):
            self.backend = LinuxMemoryBackend()
        elif sys.platform == "darwin":
            self.backend = MacMemoryBackend()
        elif sys.platform == "win32":
            self.backend = WindowsMemoryBackend()
        else:
            raise RuntimeError("支持 Windows、macOS 和 Linux，当前系统不在支持范围内。")
        self.platform_name = self.backend.platform_name

    @staticmethod
    def list_processes():
        processes = []
        for process in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                pid = process.info["pid"]
                if pid <= 0 or pid == os.getpid():
                    continue
                name = process.info["name"] or f"PID {pid}"
                command = " ".join(" ".join(process.info["cmdline"] or []).split())
                processes.append((pid, name, command or f"[{name}]"))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return sorted(processes)

    def list_mappings(self, pid):
        return [mapping for mapping in self.backend.list_mappings(pid) if "r" in mapping.permissions]

    def read_from_mapping(self, pid, mapping, offset, size):
        return self.backend.read_from_mapping(pid, mapping, offset, size)

    def read(self, pid, address, size=4):
        return self.backend.read(pid, address, size)

    def write(self, pid, address, data):
        self.backend.write(pid, address, data)

    def read_int32(self, pid, address):
        return struct.unpack("<i", self.read(pid, address, 4))[0]

    def write_int32(self, pid, address, value):
        if not -(2**31) <= value < 2**31:
            raise ValueError("数值必须位于 Int32 范围内。")
        self.write(pid, address, struct.pack("<i", value))


class MemoryEditorApp:
    SCAN_CHUNK_SIZE = 4 * 1024 * 1024
    MAX_DISPLAYED_ADDRESSES = 5000

    def __init__(self, root):
        self.root = root
        self.memory = ProcessMemory()
        self.mapping_by_label = {}
        self.scan_events = queue.Queue()
        self.scan_generation = 0
        self.scan_cancel = None

        root.title(f"跨平台进程内存编辑器 - {self.memory.platform_name}")
        root.geometry("1100x860")
        root.minsize(960, 760)
        root.configure(bg="#0b1220")
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.configure_styles()

        container = ttk.Frame(root, padding=24)
        container.pack(fill="both", expand=True)
        ttk.Label(container, text="跨平台进程内存编辑器", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="选择进程和可写映射后自动扫描；为各地址分别设置目标值，再统一执行批量修改。",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(5, 16))

        process_tools = ttk.Frame(container)
        process_tools.pack(fill="x", pady=(0, 9))
        ttk.Label(process_tools, text="筛选进程").pack(side="left", padx=(0, 10))
        self.filter_var = tk.StringVar()
        filter_entry = ttk.Entry(process_tools, textvariable=self.filter_var, width=35)
        filter_entry.pack(side="left", fill="x", expand=True)
        filter_entry.bind("<KeyRelease>", lambda _event: self.refresh_processes())
        ttk.Button(process_tools, text="刷新进程", style="Reset.TButton", command=self.refresh_processes).pack(
            side="left", padx=(10, 0)
        )

        process_frame = ttk.Frame(container)
        process_frame.pack(fill="x")
        self.process_tree = ttk.Treeview(
            process_frame,
            columns=("pid", "command"),
            show="tree headings",
            height=4,
            selectmode="browse",
        )
        self.process_tree.heading("#0", text="进程名")
        self.process_tree.heading("pid", text="PID")
        self.process_tree.heading("command", text="命令行")
        self.process_tree.column("#0", width=170, anchor="w", stretch=False)
        self.process_tree.column("pid", width=90, anchor="center", stretch=False)
        self.process_tree.column("command", width=720, anchor="w")
        process_scrollbar = ttk.Scrollbar(process_frame, orient="vertical", command=self.process_tree.yview)
        self.process_tree.configure(yscrollcommand=process_scrollbar.set)
        self.process_tree.pack(side="left", fill="x", expand=True)
        process_scrollbar.pack(side="right", fill="y")
        self.process_tree.bind("<<TreeviewSelect>>", self.on_process_select)

        mapping_tools = ttk.Frame(container, padding=(0, 16, 0, 0))
        mapping_tools.pack(fill="x")
        ttk.Label(mapping_tools, text="可写映射").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.mapping_var = tk.StringVar()
        self.mapping_box = ttk.Combobox(
            mapping_tools,
            textvariable=self.mapping_var,
            state="readonly",
            font=("Monospace", 10),
        )
        self.mapping_box.grid(row=0, column=1, sticky="ew")
        self.mapping_box.bind("<<ComboboxSelected>>", self.on_mapping_select)
        ttk.Button(mapping_tools, text="重新扫描", style="Reset.TButton", command=self.start_scan).grid(
            row=0, column=2, padx=(10, 0)
        )
        mapping_tools.columnconfigure(1, weight=1)

        self.scan_summary_var = tk.StringVar(value="尚未开始扫描")
        ttk.Label(container, textvariable=self.scan_summary_var, style="Sub.TLabel").pack(
            anchor="w", pady=(8, 4)
        )
        self.scan_progress = ttk.Progressbar(container, mode="determinate", maximum=1000)
        self.scan_progress.pack(fill="x", pady=(0, 10))

        address_frame = ttk.Frame(container)
        address_frame.pack(fill="both", expand=True)
        self.address_tree = ttk.Treeview(
            address_frame,
            columns=("address", "value", "target", "bytes"),
            show="headings",
            height=5,
            selectmode="extended",
        )
        self.address_tree.heading("address", text="扫描到的地址（Ctrl/Shift 多选）")
        self.address_tree.heading("value", text="Int32 当前值")
        self.address_tree.heading("target", text="目标值（待写入）")
        self.address_tree.heading("bytes", text="原始字节（小端序）")
        self.address_tree.column("address", width=300, anchor="center")
        self.address_tree.column("value", width=180, anchor="center")
        self.address_tree.column("target", width=180, anchor="center")
        self.address_tree.column("bytes", width=220, anchor="center")
        address_scrollbar = ttk.Scrollbar(address_frame, orient="vertical", command=self.address_tree.yview)
        self.address_tree.configure(yscrollcommand=address_scrollbar.set)
        self.address_tree.pack(side="left", fill="both", expand=True)
        address_scrollbar.pack(side="right", fill="y")
        self.address_tree.bind("<<TreeviewSelect>>", self.on_address_select)

        self.selected_var = tk.StringVar(value="尚未选择地址")
        ttk.Label(container, textvariable=self.selected_var, style="Accent.TLabel").pack(
            anchor="w", pady=(14, 8)
        )

        editor = ttk.Frame(container)
        editor.pack(fill="x")
        ttk.Label(editor, text="目标值").grid(row=0, column=0, sticky="w", padx=(0, 10))
        self.value_var = tk.StringVar()
        value_entry = ttk.Entry(editor, textvariable=self.value_var, font=("Monospace", 12))
        value_entry.grid(row=0, column=1, sticky="ew")
        value_entry.bind("<Return>", lambda _event: self.set_targets())
        ttk.Button(editor, text="设置目标值", style="Reset.TButton", command=self.set_targets).grid(
            row=0, column=2, padx=(10, 8)
        )
        ttk.Button(editor, text="执行批量修改", style="Write.TButton", command=self.write_selected).grid(
            row=0, column=3, padx=(0, 8)
        )
        ttk.Button(editor, text="一键清零", style="Zero.TButton", command=self.zero_selected).grid(
            row=0, column=4, padx=(0, 8)
        )
        ttk.Button(editor, text="刷新值", style="Reset.TButton", command=self.refresh_selected).grid(
            row=0, column=5
        )
        editor.columnconfigure(1, weight=1)

        self.result_var = tk.StringVar(value="扫描仅列出非零 Int32；表格最多显示前 5000 个结果。")
        ttk.Label(container, textvariable=self.result_var, style="Accent.TLabel", wraplength=1020).pack(
            anchor="w", pady=(16, 6)
        )
        self.status_var = tk.StringVar(
            value=f"当前后端：{self.memory.platform_name}。操作系统仍会检查进程调试和访问权限。"
        )
        ttk.Label(container, textvariable=self.status_var, style="Sub.TLabel", wraplength=1020).pack(anchor="w")
        ttk.Label(
            container,
            text="一键清零把每个选中地址的 4 字节设为零，不会清空整个映射。错误写入仍可能使目标进程崩溃。",
            style="Sub.TLabel",
        ).pack(anchor="w", pady=(6, 0))

        self.refresh_processes()
        self.root.after(100, self.process_scan_events)

    @staticmethod
    def configure_styles():
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#0b1220")
        style.configure("TLabel", background="#0b1220", foreground="#d9e6f5", font=("Sans", 11))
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
        style.configure("Zero.TButton", background="#e5b567", foreground="#2c1b03")
        style.map("Zero.TButton", background=[("active", "#f1ca86")])
        style.configure("Reset.TButton", background="#223750", foreground="#d9e6f5")
        style.map("Reset.TButton", background=[("active", "#304b69")])
        style.configure("TProgressbar", background="#63e6be", troughcolor="#111e31", bordercolor="#111e31")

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

    def selected_addresses(self):
        selected = self.address_tree.selection()
        if not selected:
            raise ValueError("请先在扫描结果中选择一个或多个地址。")
        return [int(row_id, 16) for row_id in selected]

    def on_process_select(self, _event=None):
        if not self.process_tree.selection():
            return
        try:
            pid = self.selected_pid()
            self.load_mappings()
            self.result_var.set("扫描仅列出非零 Int32；点击结果行即可选择地址。")
            self.status_var.set(f"已选择 PID {pid}；正在自动扫描第一个可写映射。")
        except (OSError, ValueError) as error:
            self.show_error(error)

    def load_mappings(self):
        try:
            pid = self.selected_pid()
        except ValueError:
            return
        try:
            mappings = [mapping for mapping in self.memory.list_mappings(pid) if "w" in mapping.permissions]
            self.mapping_by_label = {mapping.label: mapping for mapping in mappings}
            labels = list(self.mapping_by_label)
            self.mapping_box.configure(values=labels)
            self.mapping_var.set("")
            if labels:
                self.mapping_box.current(0)
                self.on_mapping_select()
            else:
                self.start_scan()
        except (OSError, ValueError) as error:
            self.show_error(error)

    def on_mapping_select(self, _event=None):
        self.start_scan()

    def start_scan(self):
        self.scan_generation += 1
        generation = self.scan_generation
        if self.scan_cancel:
            self.scan_cancel.set()
        self.scan_cancel = threading.Event()
        cancel = self.scan_cancel

        self.address_tree.delete(*self.address_tree.get_children())
        self.value_var.set("")
        self.selected_var.set("尚未选择地址")
        self.scan_progress["value"] = 0
        mapping = self.mapping_by_label.get(self.mapping_var.get())
        if not mapping:
            self.scan_summary_var.set("没有可扫描的可写映射")
            return
        try:
            pid = self.selected_pid()
        except ValueError:
            return

        self.scan_summary_var.set(f"准备扫描 0x{mapping.start:X}-0x{mapping.end:X}（{mapping.size} 字节）")

        def worker():
            found = 0
            displayed = 0
            scanned = 0
            try:
                for offset in range(0, mapping.size, self.SCAN_CHUNK_SIZE):
                    if cancel.is_set():
                        return
                    size = min(self.SCAN_CHUNK_SIZE, mapping.size - offset)
                    raw = self.memory.read_from_mapping(pid, mapping, offset, size)
                    scanned += len(raw)
                    rows = []
                    for index in range(0, len(raw) - 3, 4):
                        value = struct.unpack_from("<i", raw, index)[0]
                        if value == 0:
                            continue
                        found += 1
                        if displayed < self.MAX_DISPLAYED_ADDRESSES:
                            address = mapping.start + offset + index
                            byte_text = " ".join(f"{byte:02X}" for byte in raw[index:index + 4])
                            rows.append((address, value, byte_text))
                            displayed += 1
                    if rows:
                        self.scan_events.put((generation, "rows", rows))
                    self.scan_events.put((generation, "progress", scanned, mapping.size, found))
                self.scan_events.put((generation, "done", found, displayed))
            except (OSError, ValueError) as error:
                self.scan_events.put((generation, "error", str(error)))

        threading.Thread(target=worker, name=f"memory-scan-{pid}", daemon=True).start()

    def process_scan_events(self):
        try:
            while True:
                generation, event_type, *data = self.scan_events.get_nowait()
                if generation != self.scan_generation:
                    continue
                if event_type == "rows":
                    for address, value, byte_text in data[0]:
                        row_id = f"{address:X}"
                        if not self.address_tree.exists(row_id):
                            self.address_tree.insert(
                                "", "end", iid=row_id, values=(f"0x{address:X}", value, "", byte_text)
                            )
                elif event_type == "progress":
                    scanned, total, found = data
                    self.scan_progress["value"] = scanned / total * 1000
                    self.scan_summary_var.set(
                        f"已扫描 {scanned / 1048576:.1f}/{total / 1048576:.1f} MiB，发现 {found} 个非零 Int32"
                    )
                elif event_type == "done":
                    found, displayed = data
                    self.scan_progress["value"] = 1000
                    suffix = f"；仅显示前 {displayed} 个" if found > displayed else ""
                    self.scan_summary_var.set(f"扫描完成：发现 {found} 个非零 Int32{suffix}")
                    self.status_var.set("扫描完成。为选中地址设置目标值后，可执行批量修改或一键清零。")
                elif event_type == "error":
                    self.scan_summary_var.set("扫描失败")
                    self.show_error(data[0])
        except queue.Empty:
            pass
        self.root.after(100, self.process_scan_events)

    def on_address_select(self, _event=None):
        if not self.address_tree.selection():
            return
        try:
            addresses = self.selected_addresses()
            rows = [self.address_tree.item(f"{address:X}", "values") for address in addresses]
            values = {row[2] or row[1] for row in rows}
            if len(values) == 1:
                self.value_var.set(str(values.pop()))
            else:
                self.value_var.set("")
            if len(addresses) == 1:
                self.selected_var.set(f"选中地址：0x{addresses[0]:X}")
                self.result_var.set("输入目标值并点击“设置目标值”，再点击“执行批量修改”。")
            else:
                self.selected_var.set(f"已选择 {len(addresses)} 个地址（批量模式）")
                self.result_var.set(
                    f"已为 {len(addresses)} 个地址建立批量选择；可逐组设置不同目标值，最后统一执行。"
                )
        except (OSError, ValueError) as error:
            self.show_error(error)

    def update_address_row(self, address, value, raw):
        byte_text = " ".join(f"{byte:02X}" for byte in raw)
        row_id = f"{address:X}"
        if self.address_tree.exists(row_id):
            target = self.address_tree.set(row_id, "target")
            self.address_tree.item(row_id, values=(f"0x{address:X}", value, target, byte_text))
        return byte_text

    def set_targets(self):
        try:
            addresses = self.selected_addresses()
            try:
                value = int(self.value_var.get().strip(), 0)
            except ValueError as error:
                raise ValueError("请输入十进制整数，或带 0x 前缀的十六进制 Int32。") from error
            if not -(2**31) <= value < 2**31:
                raise ValueError("数值必须位于 Int32 范围内。")
            for address in addresses:
                self.address_tree.set(f"{address:X}", "target", str(value))
            preview = "，".join(f"0x{address:X} → {value}" for address in addresses[:4])
            if len(addresses) > 4:
                preview += f"，另 {len(addresses) - 4} 个地址"
            self.result_var.set(f"目标值已保存（尚未写入）：{preview}。")
            self.status_var.set("批量计划已更新；点击“执行批量修改”后才会实际写入。")
        except (OSError, ValueError) as error:
            self.show_error(error)

    def batch_update(self, write_targets=False):
        pid = self.selected_pid()
        addresses = self.selected_addresses()
        successes = []
        failures = []
        for address in addresses:
            try:
                if write_targets:
                    row_id = f"{address:X}"
                    target = self.address_tree.set(row_id, "target")
                    if not target:
                        raise ValueError("未设置目标值")
                    self.memory.write_int32(pid, address, int(target, 0))
                raw = self.memory.read(pid, address, 4)
                actual = struct.unpack("<i", raw)[0]
                byte_text = self.update_address_row(address, actual, raw)
                successes.append((address, actual, byte_text))
            except (OSError, ValueError) as error:
                failures.append(f"0x{address:X}：{error}")
        return pid, addresses, successes, failures

    def report_batch(self, operation, pid, addresses, successes, failures):
        self.status_var.set(
            f"{operation}完成：成功 {len(successes)}，失败 {len(failures)}，总计 {len(addresses)}。"
        )
        if successes:
            address, value, byte_text = successes[-1]
            self.result_var.set(
                f"{operation}：PID {pid}，成功 {len(successes)}/{len(addresses)}；"
                f"最后地址 0x{address:X}，Int32 {value}，字节 {byte_text}。"
            )
        else:
            self.result_var.set(f"{operation}：没有地址操作成功。")
        if failures:
            preview = "\n".join(failures[:5])
            remaining = len(failures) - 5
            if remaining > 0:
                preview += f"\n另有 {remaining} 个失败地址。"
            messagebox.showwarning(
                "批量操作部分失败",
                f"成功 {len(successes)} 个，失败 {len(failures)} 个。\n\n{preview}",
            )

    def read_selected(self):
        try:
            result = self.batch_update()
            self.report_batch("批量刷新", *result)
            _pid, addresses, successes, _failures = result
            if len(addresses) == 1 and successes:
                self.value_var.set(str(successes[0][1]))
        except (OSError, ValueError) as error:
            self.show_error(error)

    refresh_selected = read_selected

    def write_selected(self):
        try:
            result = self.batch_update(write_targets=True)
            self.report_batch("按目标值批量写入", *result)
        except (OSError, ValueError) as error:
            self.show_error(error)

    def zero_selected(self):
        try:
            addresses = self.selected_addresses()
        except ValueError as error:
            self.show_error(error)
            return
        for address in addresses:
            self.address_tree.set(f"{address:X}", "target", "0")
        self.value_var.set("0")
        self.write_selected()

    @staticmethod
    def show_error(error):
        messagebox.showerror("操作失败", str(error))

    def on_close(self):
        self.scan_generation += 1
        if self.scan_cancel:
            self.scan_cancel.set()
        self.root.destroy()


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
