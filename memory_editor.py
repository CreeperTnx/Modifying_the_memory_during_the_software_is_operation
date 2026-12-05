"""跨平台进程内存编辑器（Windows / macOS / Linux）。

自动列出进程和可读内存映射，扫描映射中的非零 Int32，
支持为每个地址单独设置目标值，然后批量写入或一键清零。
仅用于调试自己的程序。
"""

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

MAX_RESULTS = 5000
CHUNK_SIZE = 64 * 1024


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
    """各平台实现：list_mappings / _read_direct / _write_direct。"""

    platform_name = "未知平台"

    def list_mappings(self, pid):
        raise NotImplementedError

    def _read_direct(self, pid, address, size):
        raise NotImplementedError

    def _write_direct(self, pid, address, data):
        raise NotImplementedError

    def validate_range(self, pid, address, size, write=False):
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


class LinuxMemoryBackend(MemoryBackend):
    platform_name = "Linux"

    class IOVec(ctypes.Structure):
        _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        signature = [
            ctypes.c_int,
            ctypes.POINTER(self.IOVec),
            ctypes.c_ulong,
            ctypes.POINTER(self.IOVec),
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
        local = self.IOVec(ctypes.cast(buffer, ctypes.c_void_p), size)
        remote = self.IOVec(ctypes.c_void_p(address), size)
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
        local = self.IOVec(ctypes.cast(buffer, ctypes.c_void_p), len(data))
        remote = self.IOVec(ctypes.c_void_p(address), len(data))
        result = self.libc.process_vm_writev(
            pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
        )
        if result < 0:
            self._raise_system_error("写入", pid)
        if result != len(data):
            raise OSError(f"写入不完整：请求 {len(data)} 字节，实际写入 {result} 字节。")


class MachRegionBasicInfo64(ctypes.Structure):
    _fields_ = [
        ("protection", ctypes.c_int),
        ("max_protection", ctypes.c_int),
        ("inheritance", ctypes.c_int),
        ("shared", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("offset", ctypes.c_uint64),
        ("behavior", ctypes.c_int),
        ("user_wired_count", ctypes.c_ushort),
    ]


class MacMemoryBackend(MemoryBackend):
    platform_name = "macOS"

    VM_REGION_BASIC_INFO_64 = 9
    INFO_COUNT = ctypes.sizeof(MachRegionBasicInfo64) // ctypes.sizeof(ctypes.c_int)
    KERN_SUCCESS = 0
    KERN_INVALID_ADDRESS = 1
    KERN_PROTECTION_FAILURE = 2
    KERN_FAILURE = 5

    def __init__(self):
        self.libc = ctypes.CDLL(None)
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

    def _task_self(self):
        try:
            return ctypes.c_uint32.in_dll(self.libc, "mach_task_self_").value
        except ValueError:
            self.libc.mach_task_self.restype = ctypes.c_uint32
            return self.libc.mach_task_self()

    def _raise_mach_error(self, operation, pid, result):
        raw = self.libc.mach_error_string(result)
        detail = raw.decode(errors="replace") if raw else f"kern_return {result}"
        if result in (self.KERN_FAILURE, self.KERN_PROTECTION_FAILURE):
            detail += (
                "；macOS 拒绝了调试权限。需要以有调试权限的方式运行（例如 sudo），"
                "且目标进程不能被 SIP 或硬化运行时保护"
            )
        raise OSError(result, f"{operation} PID {pid} 失败：{detail}")

    def _open_task(self, pid):
        task = ctypes.c_uint32()
        result = self.libc.task_for_pid(self._task_self(), pid, ctypes.byref(task))
        if result != self.KERN_SUCCESS:
            self._raise_mach_error("获取任务端口", pid, result)
        return task.value

    def _close_task(self, task):
        self.libc.mach_port_deallocate(self._task_self(), task)

    def list_mappings(self, pid):
        task = self._open_task(pid)
        mappings = []
        address = 0
        try:
            while True:
                region_address = ctypes.c_uint64(address)
                region_size = ctypes.c_uint64()
                info = MachRegionBasicInfo64()
                info_count = ctypes.c_uint32(self.INFO_COUNT)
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
                if object_name.value:
                    self.libc.mach_port_deallocate(self._task_self(), object_name.value)
                if result == self.KERN_INVALID_ADDRESS:
                    break
                if result != self.KERN_SUCCESS:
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
            if result != self.KERN_SUCCESS:
                self._raise_mach_error("读取", pid, result)
            if output_size.value != size:
                raise OSError(f"读取不完整：请求 {size} 字节，实际读取 {output_size.value} 字节。")
            return buffer.raw[:size]
        finally:
            self._close_task(task)

    def _write_direct(self, pid, address, data):
        if len(data) > 0xFFFFFFFF:
            raise ValueError("单次写入过大。")
        task = self._open_task(pid)
        try:
            buffer = ctypes.create_string_buffer(data, len(data))
            result = self.libc.mach_vm_write(
                task, address, ctypes.cast(buffer, ctypes.c_void_p), len(data)
            )
            if result != self.KERN_SUCCESS:
                self._raise_mach_error("写入", pid, result)
        finally:
            self._close_task(task)


class WindowsMemoryBackend(MemoryBackend):
    platform_name = "Windows"

    PROCESS_VM_READ = 0x0010
    PROCESS_VM_WRITE = 0x0020
    PROCESS_VM_OPERATION = 0x0008
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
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
        self.wintypes = wintypes
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self.kernel32.OpenProcess.restype = wintypes.HANDLE
        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL
        memory_signature = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.kernel32.ReadProcessMemory.argtypes = memory_signature
        self.kernel32.ReadProcessMemory.restype = wintypes.BOOL
        self.kernel32.WriteProcessMemory.argtypes = memory_signature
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
            detail += "；Windows 拒绝了访问，受保护进程不能以此方式打开，可尝试以管理员身份运行"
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
        return (
            ("r" if readable else "-")
            + ("w" if writable else "-")
            + ("x" if executable else "-")
        )

    def list_mappings(self, pid):
        try:
            handle = self._open_process(pid, self.PROCESS_QUERY_INFORMATION, "打开进程")
        except OSError:
            handle = self._open_process(pid, self.PROCESS_QUERY_LIMITED_INFORMATION, "打开进程")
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
                    region_type = {
                        0x20000: "MEM_MAPPED",
                        0x40000: "MEM_PRIVATE",
                        0x1000000: "MEM_IMAGE",
                    }.get(info.Type, "MEM_UNKNOWN")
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
            pid,
            self.PROCESS_VM_WRITE
            | self.PROCESS_VM_OPERATION
            | self.PROCESS_QUERY_INFORMATION,
            "打开进程",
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
            raise RuntimeError(
                "缺少依赖 psutil。请先运行：python -m pip install psutil"
            )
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
        return [
            mapping
            for mapping in self.backend.list_mappings(pid)
            if "r" in mapping.permissions
        ]

    def read(self, pid, address, size=4):
        self.backend.validate_range(pid, address, size)
        return self.backend._read_direct(pid, address, size)

    def write(self, pid, address, data):
        self.backend.validate_range(pid, address, len(data), write=True)
        self.backend._write_direct(pid, address, data)

    def read_chunk(self, pid, mapping, offset, size):
        if offset < 0 or size <= 0 or offset + size > mapping.size:
            raise ValueError("映射内读取范围无效。")
        return self.backend._read_direct(pid, mapping.start + offset, size)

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
        self.scan_queue = queue.Queue()
        self.scan_generation = 0
        self.scanning = False

        self.filter_var = tk.StringVar()
        self.mapping_var = tk.StringVar()
        self.value_var = tk.StringVar()
        self.selected_var = tk.StringVar(value="未选择地址")
        self.status_var = tk.StringVar(
            value=f"当前后端：{self.memory.platform_name}。操作系统仍会检查进程调试和访问权限。"
        )
        self.result_var = tk.StringVar(value="")

        self.build_ui()
        self.refresh_processes()
        self.root.after(60, self.poll_scan_queue)

    def build_ui(self):
        root = self.root
        root.title(f"跨平台进程内存编辑器 - {self.memory.platform_name}")
        root.geometry("1140x900")
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        style = ttk.Style()
        style.configure("Title.TLabel", font=("Helvetica", 16, "bold"))
        style.configure(
            "Write.TButton", foreground="#ffffff", background="#1f6feb", font=("Helvetica", 11, "bold")
        )
        style.configure(
            "Zero.TButton", foreground="#ffffff", background="#c0392b", font=("Helvetica", 11, "bold")
        )
        style.configure("Reset.TButton", font=("Helvetica", 11))
        style.map("Write.TButton", background=[("active", "#1a5cc0")])
        style.map("Zero.TButton", background=[("active", "#a93226")])

        container = ttk.Frame(root, padding=14)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text="跨平台进程内存编辑器", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="选择进程和可读映射后自动扫描；为各地址分别设置目标值，再统一执行批量修改。",
            foreground="#57606a",
        ).pack(anchor="w", pady=(2, 10))

        toolbar = ttk.Frame(container)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Label(toolbar, text="筛选进程").pack(side="left")
        filter_entry = ttk.Entry(toolbar, textvariable=self.filter_var, width=28)
        filter_entry.pack(side="left", padx=(8, 8))
        filter_entry.bind("<Return>", lambda _event: self.refresh_processes())
        ttk.Button(toolbar, text="刷新进程列表", command=self.refresh_processes).pack(
            side="left", padx=(0, 8)
        )
        ttk.Button(toolbar, text="停止扫描", command=self.stop_scan).pack(side="left")

        process_frame = ttk.LabelFrame(container, text="进程列表（点击选择目标进程）", padding=8)
        process_frame.pack(fill="both", expand=False)
        self.process_tree = ttk.Treeview(
            process_frame, columns=("pid", "name", "cmdline"), show="headings", height=7
        )
        self.process_tree.heading("pid", text="PID")
        self.process_tree.heading("name", text="进程名")
        self.process_tree.heading("cmdline", text="命令行")
        self.process_tree.column("pid", width=90, anchor="center")
        self.process_tree.column("name", width=200, anchor="w")
        self.process_tree.column("cmdline", width=760, anchor="w")
        process_scroll = ttk.Scrollbar(process_frame, orient="vertical", command=self.process_tree.yview)
        self.process_tree.configure(yscrollcommand=process_scroll.set)
        self.process_tree.pack(side="left", fill="both", expand=True)
        process_scroll.pack(side="right", fill="y")
        self.process_tree.bind("<<TreeviewSelect>>", self.on_process_select)

        mapping_frame = ttk.LabelFrame(container, text="内存映射", padding=8)
        mapping_frame.pack(fill="x", pady=(10, 0))
        self.mapping_combo = ttk.Combobox(mapping_frame, textvariable=self.mapping_var, state="readonly")
        self.mapping_combo.pack(side="left", fill="x", expand=True)
        self.mapping_combo.bind("<<ComboboxSelected>>", lambda _event: self.on_mapping_select())
        ttk.Button(mapping_frame, text="开始扫描", command=self.start_scan).pack(
            side="left", padx=(10, 0)
        )

        address_frame = ttk.LabelFrame(container, text="扫描结果（Ctrl/Shift 多选）", padding=8)
        address_frame.pack(fill="both", expand=True, pady=(10, 0))
        self.address_tree = ttk.Treeview(
            address_frame,
            columns=("address", "value", "target", "bytes"),
            show="headings",
            height=8,
            selectmode="extended",
        )
        self.address_tree.heading("address", text="内存地址")
        self.address_tree.heading("value", text="Int32 当前值")
        self.address_tree.heading("target", text="目标值（待写入）")
        self.address_tree.heading("bytes", text="原始字节（小端序）")
        self.address_tree.column("address", width=300, anchor="center")
        self.address_tree.column("value", width=180, anchor="center")
        self.address_tree.column("target", width=180, anchor="center")
        self.address_tree.column("bytes", width=220, anchor="center")
        address_scroll = ttk.Scrollbar(address_frame, orient="vertical", command=self.address_tree.yview)
        self.address_tree.configure(yscrollcommand=address_scroll.set)
        self.address_tree.pack(side="left", fill="both", expand=True)
        address_scroll.pack(side="right", fill="y")
        self.address_tree.bind("<<TreeviewSelect>>", self.on_address_select)

        editor = ttk.Frame(container)
        editor.pack(fill="x", pady=(10, 0))
        editor.columnconfigure(1, weight=1)
        ttk.Label(editor, text="目标值").grid(row=0, column=0, sticky="w", padx=(0, 10))
        value_entry = ttk.Entry(editor, textvariable=self.value_var, font=("Menlo", 12))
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

        ttk.Label(container, textvariable=self.selected_var, foreground="#0b4f9c").pack(
            anchor="w", pady=(8, 0)
        )
        ttk.Label(container, textvariable=self.result_var, foreground="#1a7f37").pack(
            anchor="w", pady=(4, 0)
        )
        ttk.Label(
            container,
            textvariable=self.status_var,
            foreground="#57606a",
            wraplength=1100,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

    # ---------- 进程与映射 ----------

    def refresh_processes(self):
        try:
            processes = ProcessMemory.list_processes()
        except Exception as error:  # noqa: BLE001
            self.show_error(error)
            return
        keyword = self.filter_var.get().strip().lower()
        if keyword:
            processes = [
                item
                for item in processes
                if keyword in str(item[0]) or keyword in item[1].lower() or keyword in item[2].lower()
            ]
        self.process_tree.delete(*self.process_tree.get_children())
        for pid, name, command in processes:
            self.process_tree.insert("", "end", iid=str(pid), values=(pid, name, command))
        self.status_var.set(f"已加载 {len(processes)} 个进程。选择一个进程查看其内存映射。")

    def selected_pid(self):
        selection = self.process_tree.selection()
        if not selection:
            raise ValueError("请先在进程列表中选择目标进程。")
        return int(selection[0])

    def on_process_select(self, _event=None):
        self.stop_scan()
        try:
            pid = self.selected_pid()
            mappings = self.memory.list_mappings(pid)
        except Exception as error:  # noqa: BLE001
            self.show_error(error)
            return
        labels = [mapping.label for mapping in mappings]
        self.mapping_combo["values"] = labels
        self.mapping_var.set(labels[0] if labels else "")
        self.address_tree.delete(*self.address_tree.get_children())
        self.selected_var.set(f"目标进程 PID {pid}，共 {len(mappings)} 个可读映射。")
        writable = [mapping for mapping in mappings if "w" in mapping.permissions]
        if writable:
            self.mapping_var.set(writable[0].label)
        self.status_var.set(f"已选择 PID {pid}；点击“开始扫描”扫描当前映射。")

    def current_mapping(self):
        pid = self.selected_pid()
        label = self.mapping_var.get()
        if not label:
            raise ValueError("请先选择一个内存映射。")
        for mapping in self.memory.list_mappings(pid):
            if mapping.label == label:
                return pid, mapping
        raise ValueError("所选映射已失效，请重新选择进程。")

    def on_mapping_select(self):
        self.stop_scan()
        self.address_tree.delete(*self.address_tree.get_children())
        self.status_var.set("已切换映射，点击“开始扫描”重新扫描。")

    # ---------- 扫描 ----------

    def start_scan(self):
        self.stop_scan()
        try:
            pid, mapping = self.current_mapping()
        except Exception as error:  # noqa: BLE001
            self.show_error(error)
            return
        self.address_tree.delete(*self.address_tree.get_children())
        self.scan_generation += 1
        generation = self.scan_generation
        self.scanning = True
        self.status_var.set(f"正在扫描 0x{mapping.start:X} 起的映射，映射大小 {mapping.size // 1024} KB…")
        thread = threading.Thread(
            target=self.scan_worker, args=(pid, mapping, generation), daemon=True
        )
        thread.start()

    def stop_scan(self):
        if self.scanning:
            self.scan_generation += 1
            self.scanning = False
            self.status_var.set("扫描已停止。")

    def scan_worker(self, pid, mapping, generation):
        offset = 0
        found = 0
        while offset < mapping.size and found < MAX_RESULTS and generation == self.scan_generation:
            size = min(CHUNK_SIZE, mapping.size - offset)
            try:
                data = self.memory.read_chunk(pid, mapping, offset, size)
            except Exception:  # noqa: BLE001
                data = b""
                for step in range(0, size, 4096):
                    if generation != self.scan_generation:
                        break
                    try:
                        data += self.memory.read_chunk(pid, mapping, offset + step, min(4096, size - step))
                    except Exception:  # noqa: BLE001
                        data += b"\x00" * min(4096, size - step)
            if generation != self.scan_generation:
                return
            base = mapping.start + offset
            usable = len(data) // 4 * 4
            for index, (value,) in enumerate(struct.iter_unpack("<i", data[:usable])):
                if value == 0:
                    continue
                hit_address = base + index * 4
                self.scan_queue.put(("hit", hit_address, value))
                found += 1
                if found >= MAX_RESULTS:
                    break
            offset += size
            self.scan_queue.put(("progress", offset, mapping.size, found))
        self.scan_queue.put(("done", found, offset >= mapping.size, generation))

    def poll_scan_queue(self):
        try:
            while True:
                message = self.scan_queue.get_nowait()
                if message[0] == "hit":
                    _kind, address, value = message
                    raw = struct.pack("<i", value)
                    byte_text = " ".join(f"{byte:02X}" for byte in raw)
                    self.address_tree.insert(
                        "", "end", iid=f"{address:X}", values=(f"0x{address:X}", value, "", byte_text)
                    )
                elif message[0] == "progress":
                    _kind, offset, total, found = message
                    percent = 0 if total == 0 else min(100, offset * 100 // total)
                    self.status_var.set(
                        f"扫描中 {percent}%（{offset // 1024} / {total // 1024} KB），已找到 {found} 个非零 Int32。"
                    )
                elif message[0] == "done":
                    _kind, found, complete, generation = message
                    if generation == self.scan_generation:
                        self.scanning = False
                        if found >= MAX_RESULTS and not complete:
                            self.status_var.set(
                                f"扫描完成：达到上限，显示前 {MAX_RESULTS} 个非零地址。"
                            )
                        elif complete:
                            self.status_var.set(f"扫描完成：共找到 {found} 个非零 Int32 地址。")
        except queue.Empty:
            pass
        self.root.after(60, self.poll_scan_queue)

    # ---------- 地址操作 ----------

    def selected_addresses(self):
        rows = self.address_tree.selection()
        if not rows:
            raise ValueError("请先在扫描结果中选择至少一个地址。")
        return [int(row, 16) for row in rows]

    def on_address_select(self, _event=None):
        if not self.address_tree.selection():
            self.selected_var.set("未选择地址")
            return
        try:
            addresses = self.selected_addresses()
            rows = [self.address_tree.item(f"{address:X}", "values") for address in addresses]
            targets = {row[2] for row in rows if row[2]}
            if len(targets) == 1:
                self.value_var.set(targets.pop())
            elif len(addresses) == 1:
                self.value_var.set(str(rows[0][1]))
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

    def parsed_value(self):
        try:
            value = int(self.value_var.get().strip(), 0)
        except ValueError as error:
            raise ValueError("请输入十进制整数，或带 0x 前缀的十六进制 Int32。") from error
        if not -(2**31) <= value < 2**31:
            raise ValueError("数值必须位于 Int32 范围内。")
        return value

    def set_targets(self):
        try:
            addresses = self.selected_addresses()
            value = self.parsed_value()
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
                    target = self.address_tree.set(f"{address:X}", "target")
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

    def show_error(self, error):
        self.result_var.set("")
        self.status_var.set(f"操作失败：{error}")
        messagebox.showerror("操作失败", str(error))

    def on_close(self):
        self.scan_generation += 1
        self.scanning = False
        self.root.destroy()


def main():
    try:
        root = tk.Tk()
        MemoryEditorApp(root)
    except Exception as error:  # noqa: BLE001
        messagebox.showerror("启动失败", str(error))
        raise
    root.mainloop()


if __name__ == "__main__":
    main()
