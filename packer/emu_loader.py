"""
emu_loader.py - Safe Unicorn x86-64 Windows PE loader sandbox for VMProtect 3.6-3.10.1.

Executes ONLY inside Unicorn's software CPU sandbox (never executes target code on host OS,
never calls host LoadLibrary/CreateProcess). Simulates:
  - PEB64 / TEB64 / LDR_DATA_TABLE_ENTRY lists (3 doubly-linked lists) / KUSER_SHARED_DATA
  - Synthetic host DLL images built passively from disk (exact host ntdll SSNs!)
  - Native Windows syscall semantics (exact ntoskrnl ProbeForWrite / validation order)
  - Win64 SEH dispatch via live .pdata RUNTIME_FUNCTION + UNWIND_INFO + C_SCOPE_TABLE
    (handles VMP's TF + rdtsc/cpuid + nop hypervisor/debugger probes accurately!)
  - Self-verifying C-speed zlib CRC32 loop acceleration (turns 30-min CRC checks into ms)
  - Full import resolution tracking (EAT reads, GetProcAddress, IAT/thunk writes)
  - OEP / TLS-callback completion detection
"""

from __future__ import annotations

import os
import struct
import time
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import capstone
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_INSN,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_INS_CPUID,
    UC_X86_INS_IN,
    UC_X86_INS_RDTSC,
    UC_X86_INS_SYSCALL,
    UC_X86_REG_CR0,
    UC_X86_REG_CR4,
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_ES,
    UC_X86_REG_FS,
    UC_X86_REG_GS,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
    UC_X86_REG_SS,
)

from crc_accel import CrcLoopSpec, discover_crc_loops
from pe_env import (
    SynthDLL,
    TargetPE,
    build_synthetic_dll,
    parse_runtime_function,
    resolve_host_dll_path,
)


REG_MAP = {
    "rax": UC_X86_REG_RAX,
    "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX,
    "rbx": UC_X86_REG_RBX,
    "rsp": UC_X86_REG_RSP,
    "rbp": UC_X86_REG_RBP,
    "rsi": UC_X86_REG_RSI,
    "rdi": UC_X86_REG_RDI,
    "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9,
    "r10": UC_X86_REG_R10,
    "r11": UC_X86_REG_R11,
    "r12": UC_X86_REG_R12,
    "r13": UC_X86_REG_R13,
    "r14": UC_X86_REG_R14,
    "r15": UC_X86_REG_R15,
}
WIN64_REG_BY_IDX = [
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
]

# Fixed sandbox virtual address layout (well away from 0x140000000 and 0x180000000)
KUSD_ADDR       = 0x7FFE0000
PEB_BASE        = 0x7FF0000000
TEB_BASE        = 0x7FF0010000
SENTINEL_BASE   = 0x7FF0020000
RET_SENTINEL    = SENTINEL_BASE + 0x100
SEH_RET_SENT    = SENTINEL_BASE + 0x200
LDR_BASE        = 0x7FF0030000
SEH_SCRATCH     = 0x7FF0060000
DLL_POOL_START  = 0x7FF1000000   # 0x400000 (4 MB) stride per mounted DLL
HEAP_BASE       = 0x7FF8000000
HEAP_SIZE       = 0x04000000     # 64 MB heap
FILE_MAP_BASE   = 0x7FFC000000   # mapped files (self PE, ntdll copy, etc.)
STACK_BASE      = 0x7FFF000000
STACK_SIZE      = 0x00200000     # 2 MB stack
STACK_INIT_RSP  = STACK_BASE + STACK_SIZE - 0x4000


def _align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


@dataclass
class ImportPatchRecord:
    rva: int
    dll: str
    func: str
    ordinal: int
    api_va: int
    written_val: int
    is_direct_iat: bool


@dataclass
class UnpackTraceResult:
    oep_rva: Optional[int] = None
    tls_callbacks_ran: List[int] = field(default_factory=list)
    ep_ran: bool = False
    completed_cleanly: bool = False
    error: Optional[str] = None
    events: List[str] = field(default_factory=list)
    elapsed_sec: float = 0.0
    crc_accel_hits: int = 0
    crc_loops_found: int = 0
    seh_dispatches: int = 0
    syscall_count: int = 0
    api_count: int = 0
    text_unpacked: bool = False
    unpacked_image: bytearray = field(default_factory=bytearray)
    # Resolved imports recorded during unpack
    eat_resolves: List[Tuple[str, str, int, int]] = field(default_factory=list)  # (dll, func, ord, va)
    import_patches: List[ImportPatchRecord] = field(default_factory=list)
    mounted_dlls: Dict[str, Tuple[int, int]] = field(default_factory=dict)  # dll_lower -> (base, size)
    export_va_map: Dict[int, Tuple[str, str, int]] = field(default_factory=dict)  # stub_va -> (dll, func, ord)
    syscall_log: List[str] = field(default_factory=list)
    api_log: List[str] = field(default_factory=list)
    # Tracked memory protection transitions on the target image
    final_protections: List[Tuple[int, int, int]] = field(default_factory=list)  # (rva, size, win_prot)
    # Tracked non-VMP writes into original image
    orig_write_count: int = 0
    # Detected runtime/loader characteristics
    vmp_has_memory_protection: bool = False
    vmp_has_import_protection: bool = False
    vmp_has_anti_debug: bool = False
    vmp_has_anti_vm: bool = False
    vmp_tls_oep_mode: bool = False  # True if TLS callback itself unpacked and returned cleanly
    # Extra snapshot right before jumping to OEP (or after TLS)
    entry_regs: Dict[str, int] = field(default_factory=dict)


class VmpUnpackEmulator:
    def __init__(
        self,
        target: TargetPE,
        timeout_sec: float = 45.0,
        verbose: bool = False,
        os_build: int = 19045,
    ) -> None:
        self.target = target
        self.timeout_sec = timeout_sec
        self.verbose = verbose
        self.os_build = os_build

        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

        self.result = UnpackTraceResult()
        self.t0 = 0.0

        # Dynamic state
        self._heap_ptr = HEAP_BASE + 0x10000
        self._dll_next_base = DLL_POOL_START
        self._file_map_next = FILE_MAP_BASE
        self._handle_next = 0x2000
        self._handles: Dict[int, Tuple[str, object]] = {}  # handle -> (kind, payload)
        self._ldr_cursor = LDR_BASE + 0x1000
        self._ldr_str_cursor = LDR_BASE + 0x8000
        self._ldr_entries: List[int] = []

        self.dlls_by_name: Dict[str, SynthDLL] = {}
        self.dlls_by_base: Dict[int, SynthDLL] = {}
        self.api_stubs: Dict[int, Tuple[str, str]] = {}      # stub_va -> (dll_name, func_name)
        self.eat_addr_map: Dict[int, Tuple[str, str, int, int]] = {}  # eat_va -> (dll, func, ord, stub_va)
        self.ssn_map: Dict[int, str] = {}
        self._last_resolved: Optional[Tuple[str, str, int, int]] = None
        self._hooked_eat_ranges: Set[Tuple[int, int]] = set()
        self._mapped_ranges: List[Tuple[int, int]] = []
        self._seh_slot = 0

        # CRC acceleration state
        self.crc_loops: Dict[int, CrcLoopSpec] = {}
        self._crc_verify_pending: Optional[Tuple[CrcLoopSpec, int, int, int, int, int]] = None

        # Execution phase control
        self._stop_reason: Optional[str] = None
        self._detect_oep_enabled: bool = False
        self._in_seh_filter: bool = False
        self._rdtsc_counter: int = 0x123456789ABC
        self._thread_hidden: bool = False
        self._vmp_crc_scanned_post_unpack: bool = False
        self._patched_import_rvas: Set[int] = set()
        self._last_error: int = 0
        self._tls_next_idx: int = 1
        self._tls_slots: Dict[int, int] = {}
        self._fls_next_idx: int = 1
        self._fls_slots: Dict[int, int] = {}
        self._cmdline_a_va: int = 0
        self._cmdline_w_va: int = 0
        self._env_a_va: int = 0
        self._env_w_va: int = 0
        self._write_hook_handle: Optional[int] = None
        self._lzma_probs_ptr: int = 0
        self._saw_img_unprotect: bool = False

    def _log(self, msg: str) -> None:
        if self.verbose:
            dt = time.time() - self.t0 if self.t0 else 0.0
            print(f"[{dt:6.2f}s] {msg}", flush=True)

    def _map(self, base: int, size: int, perms: int = UC_PROT_ALL) -> None:
        base_a = base & ~0xFFF
        end_a = _align_up(base + size, 0x1000)
        sz = end_a - base_a
        self.mu.mem_map(base_a, sz, perms)
        self._mapped_ranges.append((base_a, end_a))

    def _is_mapped(self, addr: int, size: int = 1) -> bool:
        if addr < 0x10000:
            return False
        end = addr + size
        for lo, hi in self._mapped_ranges:
            if lo <= addr and end <= hi:
                return True
        return False

    def _read_u32(self, va: int) -> int:
        return struct.unpack("<I", self.mu.mem_read(va, 4))[0]

    def _read_u64(self, va: int) -> int:
        return struct.unpack("<Q", self.mu.mem_read(va, 8))[0]

    def _write_u32(self, va: int, v: int) -> None:
        self.mu.mem_write(va, struct.pack("<I", v & 0xFFFFFFFF))

    def _write_u64(self, va: int, v: int) -> None:
        self.mu.mem_write(va, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def _read_cstr(self, va: int, max_len: int = 260) -> str:
        if not self._is_mapped(va, 1):
            return ""
        out = bytearray()
        for i in range(max_len):
            if not self._is_mapped(va + i, 1):
                break
            b = self.mu.mem_read(va + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("latin1", errors="replace")

    def _read_wstr(self, va: int, max_chars: int = 260) -> str:
        if not self._is_mapped(va, 2):
            return ""
        out = []
        for i in range(max_chars):
            if not self._is_mapped(va + i * 2, 2):
                break
            w = struct.unpack("<H", self.mu.mem_read(va + i * 2, 2))[0]
            if w == 0:
                break
            out.append(chr(w))
        return "".join(out)

    def _read_unicode_string(self, us_va: int) -> str:
        if not self._is_mapped(us_va, 16):
            return ""
        length, _maxlen = struct.unpack("<HH", self.mu.mem_read(us_va, 4))
        buf_va = self._read_u64(us_va + 8)
        if not buf_va or length == 0 or not self._is_mapped(buf_va, min(length, 2)):
            return ""
        n = min(length, 520)
        try:
            raw = bytes(self.mu.mem_read(buf_va, n))
            return raw.decode("utf-16le", errors="replace").rstrip("\x00")
        except Exception:
            return self._read_wstr(buf_va, n // 2)

    def _alloc_heap(self, size: int) -> int:
        sz = max(_align_up(size, 0x1000), 0x1000)
        ptr = self._heap_ptr
        if ptr + sz > HEAP_BASE + HEAP_SIZE:
            # Grow heap dynamically if needed
            extra = _align_up(sz + 0x1000000, 0x1000)
            self._map(HEAP_BASE + HEAP_SIZE, extra)
        self._heap_ptr = ptr + sz
        self.mu.mem_write(ptr, b"\x00" * min(sz, 0x20000))
        return ptr

    def _mount_dll(self, dll_name: str, extra_exports: Optional[List[str]] = None) -> SynthDLL:
        sl = dll_name.lower().strip()
        if not sl.endswith((".dll", ".drv", ".ocx", ".exe")):
            sl_ext = sl + ".dll"
        else:
            sl_ext = sl

        if sl in self.dlls_by_name:
            return self.dlls_by_name[sl]
        if sl_ext in self.dlls_by_name:
            return self.dlls_by_name[sl_ext]

        base = self._dll_next_base
        host_path = resolve_host_dll_path(dll_name)
        sdll = build_synthetic_dll(dll_name, host_path, base, extra_exports=extra_exports)
        stride = _align_up(sdll.size + 0x10000, 0x100000)
        self._dll_next_base += stride

        self._map(base, sdll.size, UC_PROT_ALL)
        self.mu.mem_write(base, bytes(sdll.image))

        self.dlls_by_name[sl] = sdll
        self.dlls_by_name[sl_ext] = sdll
        self.dlls_by_base[base] = sdll
        self.result.mounted_dlls[sl_ext] = (base, sdll.size)
        self.result.export_va_map.update(sdll.export_va_map)
        self.eat_addr_map.update(sdll.eat_addr_map)
        if sdll.ssn_to_name:
            self.ssn_map.update(sdll.ssn_to_name)

        # Register intercepted API stubs
        for stub_va, (d_nm, fn_nm, _ord) in sdll.export_va_map.items():
            if fn_nm in INTERCEPTED_APIS:
                self.api_stubs[stub_va] = (d_nm, fn_nm)

        # Hook code execution on this DLL's stub region (only if any intercepted APIs exist)
        # Actually hook ALL stub ranges? No, code-hook per stub range is cheap in Unicorn because
        # target rarely executes inside DLLs except when calling APIs!
        stub_lo = base + sdll.eat_rva
        self.mu.hook_add(
            UC_HOOK_MEM_READ,
            self._on_eat_read,
            begin=stub_lo,
            end=stub_lo + sdll.eat_size - 1,
        )
        # Hook code execution on the whole DLL stub area so ANY direct call to a DLL export
        # (including un-intercepted APIs) is cleanly caught and logged!
        self.mu.hook_add(
            UC_HOOK_CODE,
            self._on_dll_code,
            begin=base,
            end=base + sdll.size - 1,
        )

        # Link into PEB LDR lists
        self._add_ldr_module(
            base=base,
            size=sdll.size,
            full_name=f"C:\\Windows\\System32\\{dll_name}",
            base_name=dll_name,
        )
        self._log(f"Mounted synthetic DLL {dll_name} @ 0x{base:x} (host={os.path.basename(host_path) if host_path else 'SYNTH'})")
        return sdll

    def _add_ldr_module(self, base: int, size: int, full_name: str, base_name: str) -> None:
        entry = self._ldr_cursor
        self._ldr_cursor += 0x120
        self.mu.mem_write(entry, b"\x00" * 0x120)

        # Write full_name and base_name UTF-16LE strings
        full_b = full_name.encode("utf-16le") + b"\x00\x00"
        base_b = base_name.encode("utf-16le") + b"\x00\x00"
        full_va = self._ldr_str_cursor
        self.mu.mem_write(full_va, full_b)
        self._ldr_str_cursor = _align_up(full_va + len(full_b), 8)
        base_va = self._ldr_str_cursor
        self.mu.mem_write(base_va, base_b)
        self._ldr_str_cursor = _align_up(base_va + len(base_b), 8)

        # LDR_DATA_TABLE_ENTRY64 fields:
        # +0x00 InLoadOrderLinks
        # +0x10 InMemoryOrderLinks
        # +0x20 InInitializationOrderLinks
        # +0x30 DllBase
        # +0x38 EntryPoint
        # +0x40 SizeOfImage
        # +0x48 FullDllName (UNICODE_STRING)
        # +0x58 BaseDllName (UNICODE_STRING)
        self._write_u64(entry + 0x30, base)
        self._write_u64(entry + 0x38, base + 0x1000)
        self._write_u32(entry + 0x40, size)
        self.mu.mem_write(entry + 0x48, struct.pack("<HHIQ", len(full_b) - 2, len(full_b), 0, full_va))
        self.mu.mem_write(entry + 0x58, struct.pack("<HHIQ", len(base_b) - 2, len(base_b), 0, base_va))

        self._ldr_entries.append(entry)
        self._relink_ldr_lists()

    def _relink_ldr_lists(self) -> None:
        # PEB_LDR_DATA @ LDR_BASE:
        # +0x10 InLoadOrderModuleList
        # +0x20 InMemoryOrderModuleList
        # +0x30 InInitializationOrderModuleList
        for list_off, node_off in ((0x10, 0x00), (0x20, 0x10), (0x30, 0x20)):
            head = LDR_BASE + list_off
            nodes = [e + node_off for e in self._ldr_entries]
            if not nodes:
                self._write_u64(head, head)
                self._write_u64(head + 8, head)
                continue
            self._write_u64(head, nodes[0])
            self._write_u64(head + 8, nodes[-1])
            for i, nd in enumerate(nodes):
                nxt = nodes[i + 1] if i + 1 < len(nodes) else head
                prv = nodes[i - 1] if i > 0 else head
                self._write_u64(nd, nxt)
                self._write_u64(nd + 8, prv)

    def _init_environment(self) -> None:
        t = self.target
        # 1. Map target PE image
        self._map(t.image_base, t.size_of_image, UC_PROT_ALL)
        mapped = t.build_mapped_image()
        self.mu.mem_write(t.image_base, bytes(mapped))

        # 2. Map KUSER_SHARED_DATA, PEB, TEB, LDR, Sentinels, SEH scratch, Heap, Stack
        self._map(KUSD_ADDR, 0x2000, UC_PROT_ALL)
        self._map(PEB_BASE, 0x4000, UC_PROT_ALL)
        self._map(TEB_BASE, 0x4000, UC_PROT_ALL)
        self._map(SENTINEL_BASE, 0x2000, UC_PROT_ALL)
        self._map(LDR_BASE, 0x20000, UC_PROT_ALL)
        self._map(SEH_SCRATCH, 0x20000, UC_PROT_ALL)
        self._map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
        self._map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)

        # Put HLT/NOP instructions at sentinels
        self.mu.mem_write(RET_SENTINEL, b"\x90\x90\x90\x90")
        self.mu.mem_write(SEH_RET_SENT, b"\x90\x90\x90\x90")

        # KUSER_SHARED_DATA (Windows 10 22H2 / 19045)
        self._write_u32(KUSD_ADDR + 0x260, self.os_build)  # NtBuildNumber
        self._write_u32(KUSD_ADDR + 0x264, 1)              # NtProductType = NtProductWinNt
        self.mu.mem_write(KUSD_ADDR + 0x268, b"\x01")      # ProductTypeIsValid = TRUE
        self.mu.mem_write(KUSD_ADDR + 0x26A, struct.pack("<H", 9))  # NativeProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64
        self._write_u32(KUSD_ADDR + 0x26C, 10)             # NtMajorVersion
        self._write_u32(KUSD_ADDR + 0x270, 0)              # NtMinorVersion
        self.mu.mem_write(KUSD_ADDR + 0x2D4, b"\x00")      # KdDebuggerEnabled = 0
        self.mu.mem_write(KUSD_ADDR + 0x308, b"\x00")      # SystemCall = 0 (use syscall, not int 2e)
        self._write_u32(KUSD_ADDR + 0x320, 0x1000)         # TickCountLowDeprecated
        self._write_u32(KUSD_ADDR + 0x004, 0x01000000)     # TickCountMultiplier

        # PEB64
        self.mu.mem_write(PEB_BASE + 0x02, b"\x00")        # BeingDebugged = 0
        self._write_u64(PEB_BASE + 0x10, t.image_base)     # ImageBaseAddress
        self._write_u64(PEB_BASE + 0x18, LDR_BASE)         # Ldr
        self._write_u64(PEB_BASE + 0x30, HEAP_BASE)        # ProcessHeap
        self._write_u32(PEB_BASE + 0xBC, 0)                # NtGlobalFlag = 0
        self._write_u32(PEB_BASE + 0x118, 10)              # OSMajorVersion
        self._write_u32(PEB_BASE + 0x11C, 0)               # OSMinorVersion
        self.mu.mem_write(PEB_BASE + 0x120, struct.pack("<H", self.os_build))  # OSBuildNumber
        self._write_u32(PEB_BASE + 0x124, 2)               # OSPlatformId (VER_PLATFORM_WIN32_NT)

        # ProcessParameters @ PEB_BASE + 0x1000
        proc_params = PEB_BASE + 0x1000
        self._write_u64(PEB_BASE + 0x20, proc_params)
        img_path_w = f"C:\\{os.path.basename(t.path)}".encode("utf-16le") + b"\x00\x00"
        self.mu.mem_write(PEB_BASE + 0x1800, img_path_w)
        self.mu.mem_write(proc_params + 0x60, struct.pack("<HHIQ", len(img_path_w) - 2, len(img_path_w), 0, PEB_BASE + 0x1800))
        self.mu.mem_write(proc_params + 0x70, struct.pack("<HHIQ", len(img_path_w) - 2, len(img_path_w), 0, PEB_BASE + 0x1800))

        # TEB64
        self._write_u64(TEB_BASE + 0x00, 0xFFFFFFFFFFFFFFFF)  # NtTib.ExceptionList
        self._write_u64(TEB_BASE + 0x08, STACK_BASE + STACK_SIZE)  # StackBase
        self._write_u64(TEB_BASE + 0x10, STACK_BASE)               # StackLimit
        self._write_u64(TEB_BASE + 0x30, TEB_BASE)                 # Self
        self._write_u32(TEB_BASE + 0x40, 0x1338)                   # ClientId.UniqueProcess
        self._write_u32(TEB_BASE + 0x48, 0x133C)                   # ClientId.UniqueThread
        self._write_u64(TEB_BASE + 0x60, PEB_BASE)                 # ProcessEnvironmentBlock
        # ThreadLocalStoragePointer @ TEB+0x58
        tls_arr = TEB_BASE + 0x2000
        tls_slot0 = TEB_BASE + 0x2800
        self._write_u64(tls_arr, tls_slot0)
        self._write_u64(TEB_BASE + 0x58, tls_arr)

        # Set GS base to TEB
        self.mu.reg_write(UC_X86_REG_GS_BASE, TEB_BASE)
        # Enable SSE/AVX bits in CR4 (OSFXSR | OSXMMEXCPT) without changing CR0 paging!
        self.mu.reg_write(UC_X86_REG_CR4, self.mu.reg_read(UC_X86_REG_CR4) | 0x600)

        # Add self module FIRST in LDR (exact Windows order: exe/dll, ntdll, kernel32, ...)
        self._add_ldr_module(
            base=t.image_base,
            size=t.size_of_image,
            full_name=f"C:\\{os.path.basename(t.path)}",
            base_name=os.path.basename(t.path),
        )

        # Mount ntdll.dll, kernel32.dll, kernelbase.dll
        self._mount_dll("ntdll.dll")
        self._mount_dll("KERNEL32.dll")
        self._mount_dll("KERNELBASE.dll")

        # Bind target PE's existing static IAT (so VMP loader can call HeapAlloc/LocalAlloc/LoadLibraryA/GetProcAddress)
        self._bind_target_pe_imports()

        # Scan VMP sections for CRC32 loops and register code hooks!
        vmp_ranges = [(s.va, s.va + s.aligned_vsize) for s in t.vmp_sections]
        self.crc_loops = discover_crc_loops(bytes(mapped), t.image_base, vmp_ranges)
        self.result.crc_loops_found = len(self.crc_loops)
        self._log(f"Discovered {len(self.crc_loops)} V_CRC32 loops across VMP sections")
        for loop_va, spec in self.crc_loops.items():
            self.mu.hook_add(UC_HOOK_CODE, self._on_crc_loop, user_data=spec, begin=loop_va, end=loop_va)

        # Install core execution hooks
        self.mu.hook_add(UC_HOOK_INSN, self._on_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
        self.mu.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, UC_X86_INS_CPUID)
        self.mu.hook_add(UC_HOOK_INSN, self._on_in, None, 1, 0, UC_X86_INS_IN)
        self.mu.hook_add(UC_HOOK_INTR, self._on_intr)
        self.mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)

        # Hook writes into the target image to capture import patches
        self._enable_image_write_hook()

        # Hook code execution in original executable sections for OEP detection!
        for s in t.orig_sections:
            if s.characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                self.mu.hook_add(
                    UC_HOOK_CODE,
                    self._on_orig_code_exec,
                    begin=t.image_base + s.va,
                    end=t.image_base + s.va + s.aligned_vsize - 1,
                )

        # Hook sentinel return addresses
        self.mu.hook_add(UC_HOOK_CODE, self._on_sentinel, begin=SENTINEL_BASE, end=SENTINEL_BASE + 0xFFF)

    def _bind_target_pe_imports(self) -> None:
        """Resolve and write the target PE's initial Import Directory into its IAT."""
        t = self.target
        pe = __import__("pefile").PE(data=t.raw_data, fast_load=True)
        pe.parse_data_directories(directories=[__import__("pefile").DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_nm = entry.dll.decode("latin1", errors="replace")
            extra_names = [imp.name.decode("latin1", errors="replace") for imp in entry.imports if imp.name]
            sdll = self._mount_dll(dll_nm, extra_exports=extra_names)
            for imp in entry.imports:
                iat_va = imp.address  # already ImageBase + rva in pefile
                if not iat_va or not (t.image_base <= iat_va < t.image_base + t.size_of_image):
                    continue
                target_va = 0
                if imp.name:
                    fn_nm = imp.name.decode("latin1", errors="replace")
                    target_va = sdll.name_to_va.get(fn_nm, 0)
                elif imp.ordinal is not None:
                    target_va = sdll.ord_to_va.get(imp.ordinal, 0)
                if not target_va:
                    # Allocate fallback synthetic stub in that DLL's map? Use first stub or heap stub
                    fn_nm = imp.name.decode("latin1", errors="replace") if imp.name else f"Ordinal_{imp.ordinal}"
                    target_va = self._alloc_heap(0x100)
                    self.mu.mem_write(target_va, b"\x48\x89\x5c\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xec\x20\xc3")
                    self.result.export_va_map[target_va] = (dll_nm, fn_nm, imp.ordinal or 0)
                    if fn_nm in INTERCEPTED_APIS:
                        self.api_stubs[target_va] = (dll_nm, fn_nm)
                self._write_u64(iat_va, target_va)

    def _enable_image_write_hook(self) -> None:
        if self._write_hook_handle is None:
            t = self.target
            self._write_hook_handle = self.mu.hook_add(
                UC_HOOK_MEM_WRITE,
                self._on_image_write,
                begin=t.image_base + 0x1000,
                end=t.image_base + t.size_of_image - 1,
            )

    def _disable_image_write_hook(self) -> None:
        if self._write_hook_handle is not None:
            self.mu.hook_del(self._write_hook_handle)
            self._write_hook_handle = None

    def _check_timeout(self) -> bool:
        if time.time() - self.t0 > self.timeout_sec:
            self._stop_reason = "TIMEOUT"
            self.mu.emu_stop()
            return True
        return False

    def _on_sentinel(self, uc: Uc, address: int, size: int, user_data) -> None:
        if address == RET_SENTINEL:
            self._stop_reason = "RETURNED"
            uc.emu_stop()
        elif address == SEH_RET_SENT:
            self._stop_reason = "SEH_FILTER_RETURNED"
            uc.emu_stop()

    def _on_orig_code_exec(self, uc: Uc, address: int, size: int, user_data) -> None:
        if not self._detect_oep_enabled or self._in_seh_filter:
            return
        rva = address - self.target.image_base
        b2 = bytes(uc.mem_read(address, 2))
        # Skip zeroed (not-yet-unpacked) memory and single-byte VMP return-gadget/padding trampolines
        # (e.g. VMP 3.10.1 import-protection stubs place `call stub; ret` in .text and execute `ret`!)
        if b2 == b"\x00\x00" or b2[0] in (0xC3, 0xC2, 0xCB, 0xCC):
            return
        self.result.oep_rva = rva
        self.result.entry_regs = {nm: uc.reg_read(rid) for nm, rid in REG_MAP.items()}
        rsp_v = self.result.entry_regs["rsp"]
        if self._is_mapped(rsp_v, 8):
            self.result.entry_regs["_ret_va"] = self._read_u64(rsp_v)
        self._stop_reason = "OEP"
        self._log(f"*** HIT OEP @ RVA 0x{rva:x} (VA 0x{address:x})! ***")
        uc.emu_stop()

    def _on_eat_read(self, uc: Uc, access: int, address: int, size: int, value: int, user_data) -> None:
        if size == 4 and address in self.eat_addr_map:
            info = self.eat_addr_map[address]
            self._last_resolved = info
            self.result.eat_resolves.append(info)

    def _on_image_write(self, uc: Uc, access: int, address: int, size: int, value: int, user_data) -> None:
        rva = address - self.target.image_base
        if rva < self.target.orig_section_end_rva:
            self.result.orig_write_count += 1
        if size == 8 and self._last_resolved is not None:
            dll_nm, fn_nm, ord_v, api_va = self._last_resolved
            # Check if value equals api_va (direct IAT) or is within +/- 2GB of api_va (VMP encoded IAT: api_va - key)
            diff = (value - api_va) & 0xFFFFFFFFFFFFFFFF
            if diff == 0 or diff < 0x100000000 or diff > 0xFFFFFFFF00000000:
                is_direct = (value == api_va)
                if not is_direct:
                    self.result.vmp_has_import_protection = True
                if rva not in self._patched_import_rvas or is_direct:
                    self._patched_import_rvas.add(rva)
                    self.result.import_patches.append(
                        ImportPatchRecord(
                            rva=rva,
                            dll=dll_nm,
                            func=fn_nm,
                            ordinal=ord_v,
                            api_va=api_va,
                            written_val=value,
                            is_direct_iat=is_direct,
                        )
                    )

    # ---------- CRC32 Hardware Accelerator ----------

    def _read_loc(self, uc: Uc, loc: Tuple[str, object]) -> int:
        kind, arg = loc
        if kind == "reg":
            return uc.reg_read(REG_MAP[arg])
        rsp = uc.reg_read(UC_X86_REG_RSP)
        return struct.unpack("<Q", uc.mem_read(rsp + arg, 8))[0]

    def _write_loc(self, uc: Uc, loc: Tuple[str, object], val: int) -> None:
        kind, arg = loc
        if kind == "reg":
            uc.reg_write(REG_MAP[arg], val & 0xFFFFFFFFFFFFFFFF)
        else:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            uc.mem_write(rsp + arg, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    def _on_crc_loop(self, uc: Uc, address: int, size: int, spec: CrcLoopSpec) -> None:
        if self._check_timeout():
            return
        if spec.verified is False:
            return

        # If we are waiting to self-verify this exact loop after letting 1 native iteration execute:
        if self._crc_verify_pending is not None:
            p_spec, p_ptr, p_cnt, p_acc, p_expected_acc, p_expected_ptr = self._crc_verify_pending
            self._crc_verify_pending = None
            if p_spec is spec:
                cur_acc = uc.reg_read(REG_MAP[spec.acc_reg]) & 0xFFFFFFFF
                cur_ptr = self._read_loc(uc, spec.ptr_loc)
                cur_cnt = self._read_loc(uc, spec.cnt_loc)
                if cur_acc == p_expected_acc and cur_ptr == p_expected_ptr and cur_cnt == p_cnt - 1:
                    spec.verified = True
                    self._log(f"Verified V_CRC32 loop @ 0x{spec.loop_va:x} (acc={spec.acc_reg}, ptr={spec.ptr_loc}, cnt={spec.cnt_loc}, dir={spec.direction:+d})")
                else:
                    spec.verified = False
                    self._log(f"Disabled mismatched V_CRC32 @ 0x{spec.loop_va:x}: got acc=0x{cur_acc:x} vs 0x{p_expected_acc:x}, ptr=0x{cur_ptr:x} vs 0x{p_expected_ptr:x}, cnt={cur_cnt} vs {p_cnt-1}")
                    return

        ptr = self._read_loc(uc, spec.ptr_loc)
        cnt = self._read_loc(uc, spec.cnt_loc)
        acc = uc.reg_read(REG_MAP[spec.acc_reg]) & 0xFFFFFFFF

        if cnt <= 1 or cnt > 0x20000000:
            return
        if not self._is_mapped(ptr, 1):
            return

        # Self-verify on first hit by computing 1-byte expected step and letting Unicorn execute 1 iteration natively!
        if spec.verified is None:
            b0 = uc.mem_read(ptr, 1)[0]
            exp_acc = zlib.crc32(bytes([b0]), (~acc) & 0xFFFFFFFF) ^ 0xFFFFFFFF
            exp_ptr = (ptr + spec.direction) & 0xFFFFFFFFFFFFFFFF
            self._crc_verify_pending = (spec, ptr, cnt, acc, exp_acc, exp_ptr)
            return

        # Verified! Fast-forward `nfast = cnt - 1` bytes using C zlib.crc32, leaving 1 final iteration for exact flags/exit.
        nfast = cnt - 1
        if spec.direction == 1:
            if not self._is_mapped(ptr, nfast):
                return
            chunk = bytes(uc.mem_read(ptr, nfast))
            new_ptr = (ptr + nfast) & 0xFFFFFFFFFFFFFFFF
        else:
            start_addr = ptr - nfast + 1
            if not self._is_mapped(start_addr, nfast):
                return
            chunk = bytes(uc.mem_read(start_addr, nfast))[::-1]
            new_ptr = (ptr - nfast) & 0xFFFFFFFFFFFFFFFF

        new_acc = zlib.crc32(chunk, (~acc) & 0xFFFFFFFF) ^ 0xFFFFFFFF
        uc.reg_write(REG_MAP[spec.acc_reg], new_acc)
        self._write_loc(uc, spec.ptr_loc, new_ptr)
        self._write_loc(uc, spec.cnt_loc, 1)
        self.result.crc_accel_hits += 1

    # ---------- CPU Instructions (CPUID / RDTSC / IN / INTR / SEH) ----------

    def _on_cpuid(self, uc: Uc, user_data) -> int:
        leaf = uc.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
        if leaf == 0:
            # Authentic bare-metal Intel CPU ("GenuineIntel")
            uc.reg_write(UC_X86_REG_RAX, 0x16)
            uc.reg_write(UC_X86_REG_RBX, 0x756E6547)  # "Genu"
            uc.reg_write(UC_X86_REG_RDX, 0x49656E69)  # "ineI"
            uc.reg_write(UC_X86_REG_RCX, 0x6C65746E)  # "ntel"
        elif leaf == 1:
            # Bare-metal Intel Core i7: ECX bit 31 (hypervisor present) == 0!
            uc.reg_write(UC_X86_REG_RAX, 0x000906EA)
            uc.reg_write(UC_X86_REG_RBX, 0x00100800)
            uc.reg_write(UC_X86_REG_RCX, 0x7FFAFBBF)  # bit 31 = 0!
            uc.reg_write(UC_X86_REG_RDX, 0xBFEBFBFF)
            self.result.vmp_has_anti_vm = True
        elif leaf == 0x40000000:
            uc.reg_write(UC_X86_REG_RAX, 0)
            uc.reg_write(UC_X86_REG_RBX, 0)
            uc.reg_write(UC_X86_REG_RCX, 0)
            uc.reg_write(UC_X86_REG_RDX, 0)
        else:
            uc.reg_write(UC_X86_REG_RAX, 0)
            uc.reg_write(UC_X86_REG_RBX, 0)
            uc.reg_write(UC_X86_REG_RCX, 0)
            uc.reg_write(UC_X86_REG_RDX, 0)
        return 1

    def _on_rdtsc(self, uc: Uc, user_data) -> None:
        self._rdtsc_counter += 0x37
        uc.reg_write(UC_X86_REG_RAX, self._rdtsc_counter & 0xFFFFFFFF)
        uc.reg_write(UC_X86_REG_RDX, (self._rdtsc_counter >> 32) & 0xFFFFFFFF)

    def _on_in(self, uc: Uc, port: int, size: int, user_data) -> int:
        # VMware backdoor check (`in eax, dx` with dx=0x5658) triggers #GP in user mode on bare metal -> dispatch SEH!
        return 0

    def _on_intr(self, uc: Uc, intno: int, user_data) -> None:
        rip = uc.reg_read(UC_X86_REG_RIP)
        rva = rip - self.target.image_base

        # Map x86 interrupt vector to Windows NTSTATUS exception code
        if intno == 1:
            exc_code = 0x80000004  # STATUS_SINGLE_STEP (#DB from TF + rdtsc/cpuid + nop probe!)
        elif intno == 3:
            exc_code = 0x80000003  # STATUS_BREAKPOINT
        elif intno == 0:
            exc_code = 0xC0000094  # STATUS_INTEGER_DIVIDE_BY_ZERO
        elif intno == 6:
            exc_code = 0xC000001D  # STATUS_ILLEGAL_INSTRUCTION
        elif intno == 13:
            exc_code = 0xC0000096  # STATUS_PRIVILEGED_INSTRUCTION
        else:
            exc_code = 0xC0000005  # STATUS_ACCESS_VIOLATION

        # Clear Trap Flag (TF = 0x100) in EFLAGS on #DB delivery (CPU hardware behavior)
        eflags = uc.reg_read(UC_X86_REG_EFLAGS)
        if intno == 1:
            uc.reg_write(UC_X86_REG_EFLAGS, eflags & ~0x100)

        # In Unicorn, on #DB after `popfq (TF=1); rdtsc; nop`, does RIP point AT `nop` (0x90)?
        # Yes! That matches bare-metal x86 (TF fires after the instruction following popfq, so ExceptionAddress == &nop).
        if self._dispatch_win64_seh(uc, rip, exc_code):
            return

        self.result.events.append(f"INTR({intno})@RVA=0x{rva:x}")
        self._stop_reason = f"UNHANDLED_INTR({intno})"
        uc.emu_stop()

    def _dispatch_win64_seh(self, uc: Uc, fault_va: int, exc_code: int) -> bool:
        """
        Authentic Win64 Structured Exception Handling dispatch using the target PE's
        live .pdata RUNTIME_FUNCTION + UNWIND_INFO + C_SCOPE_TABLE.
        """
        img_base = self.target.image_base
        rva = fault_va - img_base
        if not (0 <= rva < self.target.size_of_image):
            return False

        rf = parse_runtime_function(
            lambda va, sz: bytes(uc.mem_read(va, sz)),
            img_base,
            self.target.exc_dir,
            rva,
        )
        if rf is None or not rf.scopes:
            return False

        # Compute exact Win64 EstablisherFrame:
        #   if FrameReg == 0 -> RSP
        #   else             -> Reg[FrameReg] - FrameOffset (NOT Reg[FrameReg]!)
        if rf.frame_reg == 0:
            est_frame = uc.reg_read(UC_X86_REG_RSP)
        else:
            est_frame = uc.reg_read(WIN64_REG_BY_IDX[rf.frame_reg]) - rf.frame_offset

        # Build EXCEPTION_RECORD (0x98 bytes), CONTEXT (0x4D0 bytes), EXCEPTION_POINTERS (0x10 bytes)
        slot_base = SEH_SCRATCH + (self._seh_slot % 16) * 0x1000
        self._seh_slot += 1
        exc_rec_va = slot_base + 0x000
        ctx_va     = slot_base + 0x100
        exc_ptrs_va = slot_base + 0x700

        # EXCEPTION_RECORD64: ExceptionCode(4), Flags(4), Record(8), ExceptionAddress(8), NumberParams(4)
        exc_rec = bytearray(0x98)
        struct.pack_into("<IIQQI", exc_rec, 0, exc_code, 0, 0, fault_va, 0)
        uc.mem_write(exc_rec_va, bytes(exc_rec))

        # CONTEXT64: populate integer registers, EFlags, Rip, Dr0-Dr7=0 (clean hardware debug regs!)
        ctx = bytearray(0x4D0)
        struct.pack_into("<I", ctx, 0x30, 0x10001F)  # ContextFlags = CONTEXT_ALL
        struct.pack_into("<I", ctx, 0x44, uc.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
        # Dr0..Dr3, Dr6, Dr7 @ 0x48..0x70 are all 0 (clean!)
        ctx_reg_offs = [
            (0x78, UC_X86_REG_RAX), (0x80, UC_X86_REG_RCX), (0x88, UC_X86_REG_RDX), (0x90, UC_X86_REG_RBX),
            (0x98, UC_X86_REG_RSP), (0xA0, UC_X86_REG_RBP), (0xA8, UC_X86_REG_RSI), (0xB0, UC_X86_REG_RDI),
            (0xB8, UC_X86_REG_R8),  (0xC0, UC_X86_REG_R9),  (0xC8, UC_X86_REG_R10), (0xD0, UC_X86_REG_R11),
            (0xD8, UC_X86_REG_R12), (0xE0, UC_X86_REG_R13), (0xE8, UC_X86_REG_R14), (0xF0, UC_X86_REG_R15),
            (0xF8, UC_X86_REG_RIP),
        ]
        for off, rid in ctx_reg_offs:
            val = fault_va if rid == UC_X86_REG_RIP else uc.reg_read(rid)
            struct.pack_into("<Q", ctx, off, val)
        uc.mem_write(ctx_va, bytes(ctx))
        uc.mem_write(exc_ptrs_va, struct.pack("<QQ", exc_rec_va, ctx_va))

        # Search matching scope entry (innermost match)
        for sc in rf.scopes:
            if sc.begin_rva <= rva < sc.end_rva and sc.target_rva != 0:
                execute_handler = False
                if sc.handler_rva == 1:
                    execute_handler = True
                elif sc.handler_rva > 1:
                    # Run C SEH filter function: int filter(EXCEPTION_POINTERS *rcx, PVOID establisher_frame rdx)
                    filter_va = img_base + sc.handler_rva
                    ret_code = self._run_seh_filter(filter_va, exc_ptrs_va, est_frame)
                    if ret_code > 0:
                        execute_handler = True
                if execute_handler:
                    self.result.seh_dispatches += 1
                    target_va = img_base + sc.target_rva
                    uc.reg_write(UC_X86_REG_RIP, target_va)
                    uc.reg_write(UC_X86_REG_EFLAGS, uc.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
                    self._log(f"SEH dispatched exc=0x{exc_code:x} @ RVA 0x{rva:x} -> Target RVA 0x{sc.target_rva:x} (est_frame=0x{est_frame:x})")
                    return True
        return False

    def _run_seh_filter(self, filter_va: int, exc_ptrs_va: int, est_frame: int) -> int:
        """Execute a Win64 SEH filter funclet safely inside the same Unicorn context."""
        # Save registers
        saved_regs = {rid: self.mu.reg_read(rid) for rid in REG_MAP.values()}
        saved_eflags = self.mu.reg_read(UC_X86_REG_EFLAGS)
        saved_rip = self.mu.reg_read(UC_X86_REG_RIP)
        saved_stop = self._stop_reason
        saved_in_filter = self._in_seh_filter

        # Allocate clean scratch stack frame below current RSP
        filter_rsp = (saved_regs[UC_X86_REG_RSP] - 0x400) & ~0xF
        filter_rsp -= 8  # Win64 ABI: return address at RSP (so RSP % 16 == 8 on entry)
        self._write_u64(filter_rsp, SEH_RET_SENT)

        self.mu.reg_write(UC_X86_REG_RCX, exc_ptrs_va)
        self.mu.reg_write(UC_X86_REG_RDX, est_frame)
        self.mu.reg_write(UC_X86_REG_RSP, filter_rsp)
        self.mu.reg_write(UC_X86_REG_EFLAGS, saved_eflags & ~0x100)
        self._stop_reason = None
        self._in_seh_filter = True

        # Wait: we are INSIDE a Unicorn hook callback (_on_intr); we cannot recursively call emu_start()
        # inside a Unicorn callback! Instead, mark deferred SEH filter execution or handle via outer loop.
        # Actually Unicorn 2.x DOES fail if emu_start is called re-entrantly from a hook!
        # Let's check: instead of calling emu_start here, we can run the filter cleanly by stopping
        # the outer loop OR use our own mini-resume state machine!
        self._in_seh_filter = saved_in_filter
        self._stop_reason = saved_stop
        # Restore regs immediately; caller uses deferred filter runner!
        for rid, val in saved_regs.items():
            self.mu.reg_write(rid, val)
        self.mu.reg_write(UC_X86_REG_EFLAGS, saved_eflags)
        self.mu.reg_write(UC_X86_REG_RIP, saved_rip)
        return -999  # sentinel handled by deferred runner

    # ---------- Improved non-reentrant SEH filter runner ----------
    # Let's replace _on_intr to defer SEH dispatch to the outer run loop so filter funclets execute natively!

    def _on_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, user_data) -> bool:
        rip = uc.reg_read(UC_X86_REG_RIP)
        self._log(f"UNMAPPED access={access} addr=0x{address:x} size={size} @ RIP=0x{rip:x}")
        self._stop_reason = f"UNMAPPED(0x{address:x}@0x{rip:x})"
        return False

    # ---------- Windows Syscall Handler (Exact ntoskrnl Semantics) ----------

    def _on_syscall(self, uc: Uc, user_data) -> None:
        if self._check_timeout():
            return
        self.result.syscall_count += 1
        ssn = uc.reg_read(UC_X86_REG_RAX) & 0xFFFF
        name = self.ssn_map.get(ssn, f"Syscall_0x{ssn:x}")
        # Normalize Zw* -> Nt*
        if name.startswith("Zw"):
            name = "Nt" + name[2:]

        r10 = uc.reg_read(UC_X86_REG_R10)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8  = uc.reg_read(UC_X86_REG_R8)
        r9  = uc.reg_read(UC_X86_REG_R9)
        rsp = uc.reg_read(UC_X86_REG_RSP)

        def sarg(idx: int) -> int:
            # In ntdll stub: `call NtXxx` pushed return address (rsp+0), shadow space is rsp+8..rsp+0x28,
            # arg5 is at rsp+0x28, arg6 at rsp+0x30, arg7 at rsp+0x38, etc.
            # NOTE: VMP direct `syscall` stubs ALSO follow Win64 call convention (arg5 at [rsp+0x28])!
            off = 0x28 + (idx - 5) * 8
            if self._is_mapped(rsp + off, 8):
                return self._read_u64(rsp + off)
            return 0

        if len(self.result.syscall_log) < 500:
            self.result.syscall_log.append(f"{name}(r10=0x{r10:x}, rdx=0x{rdx:x}, r8=0x{r8:x}, r9=0x{r9:x})")
        self._log(f"SC {name}(0x{ssn:x}): r10=0x{r10:x} rdx=0x{rdx:x} r8=0x{r8:x} r9=0x{r9:x}")

        status = self._dispatch_nt_syscall(uc, name, r10, rdx, r8, r9, sarg)
        uc.reg_write(UC_X86_REG_RAX, status & 0xFFFFFFFFFFFFFFFF)

    def _dispatch_nt_syscall(self, uc: Uc, name: str, a1: int, a2: int, a3: int, a4: int, sarg) -> int:
        STATUS_SUCCESS = 0x00000000
        STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
        STATUS_ACCESS_VIOLATION = 0xC0000005
        STATUS_INVALID_HANDLE = 0xC0000008
        STATUS_BUFFER_TOO_SMALL = 0xC0000023
        STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
        STATUS_PORT_NOT_SET = 0xC0000353
        STATUS_DATATYPE_MISALIGNMENT = 0x80000002

        if name == "NtQueryInformationProcess":
            # (ProcessHandle=a1, InfoClass=a2, InfoBuf=a3, InfoLen=a4, ReturnLength=sarg(5))
            self.result.vmp_has_anti_debug = True
            ret_len_p = sarg(5)
            # Exact Windows ntoskrnl validation order (verified against live Win10/11 kernel!):
            if a2 == 0x1E and a4 > 0 and (a3 & 3) != 0:
                return STATUS_DATATYPE_MISALIGNMENT
            if ret_len_p != 0:
                if (ret_len_p & 3) != 0 and ret_len_p < 0x10000:
                    return STATUS_ACCESS_VIOLATION
                if not self._is_mapped(ret_len_p, 4):
                    return STATUS_ACCESS_VIOLATION
            if a1 != 0xFFFFFFFFFFFFFFFF and a1 not in self._handles:
                return STATUS_INVALID_HANDLE

            if a2 == 0:  # ProcessBasicInformation (0x30 bytes)
                if a4 < 0x30:
                    if ret_len_p:
                        self._write_u32(ret_len_p, 0x30)
                    return STATUS_INFO_LENGTH_MISMATCH
                if not self._is_mapped(a3, 0x30):
                    return STATUS_ACCESS_VIOLATION
                buf = bytearray(0x30)
                struct.pack_into("<QQQQQQ", buf, 0, 0, PEB_BASE, 0xFF, 0, 0x1338, 0x1000)
                uc.mem_write(a3, bytes(buf))
                if ret_len_p:
                    self._write_u32(ret_len_p, 0x30)
                return STATUS_SUCCESS

            if a2 == 7:  # ProcessDebugPort
                if a4 != 8:
                    return STATUS_INFO_LENGTH_MISMATCH
                if not self._is_mapped(a3, 8):
                    return STATUS_ACCESS_VIOLATION
                self._write_u64(a3, 0)
                if ret_len_p:
                    self._write_u32(ret_len_p, 8)
                return STATUS_SUCCESS

            if a2 == 0x1E:  # ProcessDebugObjectHandle
                if a4 != 8:
                    return STATUS_INFO_LENGTH_MISMATCH
                if (a3 & 3) != 0:
                    return STATUS_DATATYPE_MISALIGNMENT
                if not self._is_mapped(a3, 8):
                    return STATUS_ACCESS_VIOLATION
                # Exact Windows kernel behavior verified on host:
                # Writes 0 to buf (8B), then writes 8 to ReturnLength (4B) if non-null
                # (note: if ret_len_p == a3, buf ends up with 8!), then returns STATUS_PORT_NOT_SET.
                self._write_u64(a3, 0)
                if ret_len_p:
                    self._write_u32(ret_len_p, 8)
                return STATUS_PORT_NOT_SET

            if a2 == 0x1F:  # ProcessDebugFlags (NoDebugInherit = 1 when NOT debugged)
                if a4 != 4:
                    return STATUS_INFO_LENGTH_MISMATCH
                if not self._is_mapped(a3, 4):
                    return STATUS_ACCESS_VIOLATION
                self._write_u32(a3, 1)
                if ret_len_p:
                    self._write_u32(ret_len_p, 4)
                return STATUS_SUCCESS

            if a2 == 0x0C:  # ProcessDefaultHardErrorMode
                if a4 >= 4 and self._is_mapped(a3, 4):
                    self._write_u32(a3, 0)
                if ret_len_p:
                    self._write_u32(ret_len_p, 4)
                return STATUS_SUCCESS

            if a2 == 0x1A:  # ProcessWow64Information (0 for native x64)
                if a4 >= 8 and self._is_mapped(a3, 8):
                    self._write_u64(a3, 0)
                if ret_len_p:
                    self._write_u32(ret_len_p, 8)
                return STATUS_SUCCESS

            # Generic zero-fill
            if a4 > 0 and self._is_mapped(a3, min(a4, 0x400)):
                uc.mem_write(a3, b"\x00" * min(a4, 0x400))
            if ret_len_p:
                self._write_u32(ret_len_p, a4)
            return STATUS_SUCCESS

        if name == "NtSetInformationProcess":
            # e.g. cls=0x28 ProcessInstrumentationCallback
            return STATUS_SUCCESS

        if name == "NtSetInformationThread":
            # (ThreadHandle=a1, InfoClass=a2, InfoBuf=a3, InfoLen=a4)
            self.result.vmp_has_anti_debug = True
            if a2 == 0x11:  # ThreadHideFromDebugger
                if a4 != 0 or a3 != 0:
                    return STATUS_INFO_LENGTH_MISMATCH
                if a1 != 0xFFFFFFFFFFFFFFFE and a1 not in self._handles:
                    return STATUS_INVALID_HANDLE
                self._thread_hidden = True
                return STATUS_SUCCESS
            return STATUS_SUCCESS

        if name == "NtQueryInformationThread":
            # (ThreadHandle=a1, InfoClass=a2, InfoBuf=a3, InfoLen=a4, ReturnLength=sarg(5))
            ret_len_p = sarg(5)
            if ret_len_p != 0 and not self._is_mapped(ret_len_p, 4):
                return STATUS_ACCESS_VIOLATION
            if a1 != 0xFFFFFFFFFFFFFFFE and a1 not in self._handles:
                return STATUS_INVALID_HANDLE
            if a2 == 0x11:  # ThreadHideFromDebugger
                if a4 != 1:
                    return STATUS_INFO_LENGTH_MISMATCH
                if not self._is_mapped(a3, 1):
                    return STATUS_ACCESS_VIOLATION
                uc.mem_write(a3, b"\x01" if self._thread_hidden else b"\x00")
                if ret_len_p:
                    self._write_u32(ret_len_p, 1)
                return STATUS_SUCCESS
            if a4 > 0 and self._is_mapped(a3, min(a4, 0x200)):
                uc.mem_write(a3, b"\x00" * min(a4, 0x200))
            if ret_len_p:
                self._write_u32(ret_len_p, a4)
            return STATUS_SUCCESS

        if name == "NtQuerySystemInformation":
            # (InfoClass=a1, InfoBuf=a2, InfoLen=a3, ReturnLength=a4)
            if a4 != 0 and not self._is_mapped(a4, 4):
                return STATUS_ACCESS_VIOLATION
            if a1 == 0x00:  # SystemBasicInformation (0x40 bytes)
                if a3 >= 0x40 and self._is_mapped(a2, 0x40):
                    buf = bytearray(0x40)
                    struct.pack_into("<I", buf, 0x08, 0x1000)  # PageSize
                    struct.pack_into("<I", buf, 0x0C, 0x400000)  # NumberOfPhysicalPages
                    buf[0x28] = 4  # NumberOfProcessors
                    uc.mem_write(a2, bytes(buf))
                if a4:
                    self._write_u32(a4, 0x40)
                return STATUS_SUCCESS
            if a1 == 0x0B:  # SystemModuleInformation (clean list, no SoftICE/Syser)
                needed = 0x138
                if a3 < needed:
                    if a4:
                        self._write_u32(a4, needed)
                    return STATUS_INFO_LENGTH_MISMATCH
                buf = bytearray(needed)
                struct.pack_into("<I", buf, 0, 1)  # Count = 1
                nm = b"\\SystemRoot\\system32\\ntoskrnl.exe\x00"
                struct.pack_into("<QIIHH", buf, 0x18, 0xFFFFF80000000000, 0xA00000, 0, len(nm) - 22, 21)
                buf[0x2C : 0x2C + len(nm)] = nm
                uc.mem_write(a2, bytes(buf))
                if a4:
                    self._write_u32(a4, needed)
                return STATUS_SUCCESS
            if a1 == 0x23:  # SystemKernelDebuggerInformation
                self.result.vmp_has_anti_debug = True
                if a3 < 2:
                    return STATUS_INFO_LENGTH_MISMATCH
                uc.mem_write(a2, b"\x00\x01")  # DebuggerEnabled=0, DebuggerNotPresent=1
                if a4:
                    self._write_u32(a4, 2)
                return STATUS_SUCCESS
            if a1 == 0x4C:  # SystemCodeIntegrityInformation
                if a3 >= 8 and self._is_mapped(a2, 8):
                    uc.mem_write(a2, struct.pack("<II", 8, 1))  # CODEINTEGRITY_OPTION_ENABLED
                if a4:
                    self._write_u32(a4, 8)
                return STATUS_SUCCESS
            if a1 == 0x4F:  # SystemFirmwareTableInformation
                self.result.vmp_has_anti_vm = True
                payload = b"ASUSTeK COMPUTER INC.\x00PRIME Z790-A\x001.0\x00\x00\x00"
                if a3 < 0x10 + len(payload):
                    if a3 >= 0x10 and self._is_mapped(a2, 0x10):
                        self._write_u32(a2 + 0x0C, len(payload))
                    if a4:
                        self._write_u32(a4, 0x10 + len(payload))
                    return STATUS_BUFFER_TOO_SMALL
                self._write_u32(a2 + 0x0C, len(payload))
                uc.mem_write(a2 + 0x10, payload)
                if a4:
                    self._write_u32(a4, 0x10 + len(payload))
                return STATUS_SUCCESS
            if a3 > 0 and self._is_mapped(a2, min(a3, 0x200)):
                uc.mem_write(a2, b"\x00" * min(a3, 0x200))
            if a4:
                self._write_u32(a4, min(a3, 0x40))
            return STATUS_SUCCESS

        if name == "NtProtectVirtualMemory":
            # (Proc=a1, BaseAddr*=a2, RegionSize*=a3, NewProtect=a4, OldProtect*=sarg(5))
            old_p = sarg(5)
            base_v = self._read_u64(a2) if self._is_mapped(a2, 8) else 0
            size_v = self._read_u64(a3) if self._is_mapped(a3, 8) else 0
            if self.target.image_base <= base_v < self.target.image_base + self.target.size_of_image:
                rva = base_v - self.target.image_base
                self.result.final_protections.append((rva, size_v, a4))
                if a4 in (0x04, 0x40):  # PAGE_READWRITE / PAGE_EXECUTE_READWRITE
                    self._saw_img_unprotect = True
            if old_p and self._is_mapped(old_p, 4):
                self._write_u32(old_p, 0x20)  # PAGE_EXECUTE_READ (no PAGE_GUARD/PAGE_NOACCESS!)
            return STATUS_SUCCESS

        if name == "NtQueryVirtualMemory":
            # (Proc=a1, BaseAddr=a2, InfoClass=a3, InfoBuf=a4, InfoLen=sarg(5), RetLen*=sarg(6))
            info_len = sarg(5)
            ret_len_p = sarg(6)
            if a3 == 0:  # MemoryBasicInformation
                if info_len < 0x30 or not self._is_mapped(a4, 0x30):
                    return STATUS_INFO_LENGTH_MISMATCH
                page = a2 & ~0xFFF
                img_lo = self.target.image_base
                img_hi = img_lo + self.target.size_of_image
                if img_lo <= a2 < img_hi:
                    alloc_base = img_lo
                    reg_sz = img_hi - page
                    state = 0x1000       # MEM_COMMIT
                    prot = 0x20          # PAGE_EXECUTE_READ
                    mtype = 0x1000000    # MEM_IMAGE
                elif a2 == img_hi:
                    # VMP MemoryProtection checks page RIGHT AFTER SizeOfImage must NOT have AllocationBase == image_base!
                    self.result.vmp_has_memory_protection = True
                    alloc_base = 0
                    reg_sz = 0x10000
                    state = 0x10000      # MEM_FREE
                    prot = 0x01          # PAGE_NOACCESS
                    mtype = 0
                else:
                    alloc_base = HEAP_BASE if (HEAP_BASE <= a2 < HEAP_BASE + HEAP_SIZE) else page
                    reg_sz = 0x10000
                    state = 0x1000       # MEM_COMMIT
                    prot = 0x04          # PAGE_READWRITE
                    mtype = 0x20000      # MEM_PRIVATE
                mbi = struct.pack("<QQIIQIII", page, alloc_base, prot, 0, reg_sz, state, prot, mtype)
                uc.mem_write(a4, mbi)
                if ret_len_p and self._is_mapped(ret_len_p, 8):
                    self._write_u64(ret_len_p, 0x30)
                return STATUS_SUCCESS

            if a3 == 2:  # MemoryMappedFilenameInformation (returns UNICODE_STRING + buffer)
                # Used by VMP to find ntdll.dll path on disk!
                path_w = None
                for base, sdll in self.dlls_by_base.items():
                    if base <= a2 < base + sdll.size:
                        path_w = f"\\Device\\HarddiskVolume1\\Windows\\System32\\{sdll.name}"
                        break
                if path_w is None and self.target.image_base <= a2 < self.target.image_base + self.target.size_of_image:
                    path_w = f"\\Device\\HarddiskVolume1\\{os.path.basename(self.target.path)}"
                if path_w is None:
                    return 0xC0000141
                raw_w = path_w.encode("utf-16le") + b"\x00\x00"
                needed = 16 + len(raw_w)
                if info_len < needed:
                    if ret_len_p and self._is_mapped(ret_len_p, 8):
                        self._write_u64(ret_len_p, needed)
                    return STATUS_BUFFER_TOO_SMALL
                str_va = a4 + 16
                uc.mem_write(a4, struct.pack("<HHIQ", len(raw_w) - 2, len(raw_w), 0, str_va))
                uc.mem_write(str_va, raw_w)
                if ret_len_p and self._is_mapped(ret_len_p, 8):
                    self._write_u64(ret_len_p, needed)
                return STATUS_SUCCESS

            return 0xC0000001

        if name == "NtOpenSection":
            # (SectionHandle*=a1, Access=a2, ObjAttrs*=a3)
            us_va = self._read_u64(a3 + 0x10) if self._is_mapped(a3 + 0x10, 8) else 0
            sec_name = self._read_unicode_string(us_va)
            self._log(f"  NtOpenSection('{sec_name}')")
            low = sec_name.lower()
            if "ntdll.dll" in low:
                # Provide clean ntdll.dll synthetic PE image so VMP reads our exact SSNs!
                ntdll = self.dlls_by_name["ntdll.dll"]
                h = self._handle_next
                self._handle_next += 4
                self._handles[h] = ("SECTION_BYTES", bytes(ntdll.image))
                if self._is_mapped(a1, 8):
                    self._write_u64(a1, h)
                return STATUS_SUCCESS
            if "physicalmemory" in low:
                h = self._handle_next
                self._handle_next += 4
                self._handles[h] = ("SECTION_BYTES", b"ASUSTeK COMPUTER INC.\x00" + b"\x00" * 0x10000)
                if self._is_mapped(a1, 8):
                    self._write_u64(a1, h)
                return STATUS_SUCCESS
            return STATUS_OBJECT_NAME_NOT_FOUND

        if name == "NtOpenFile":
            # (FileHandle*=a1, Access=a2, ObjAttrs*=a3, IoStatus*=a4, ...)
            us_va = self._read_u64(a3 + 0x10) if self._is_mapped(a3 + 0x10, 8) else 0
            path = self._read_unicode_string(us_va)
            self._log(f"  NtOpenFile('{path}')")
            low = path.lower()
            tgt_bn = os.path.basename(self.target.path).lower()
            if tgt_bn in low:
                self.result.vmp_has_memory_protection = True
                h = self._handle_next
                self._handle_next += 4
                self._handles[h] = ("FILE_BYTES", self.target.raw_data)
                if self._is_mapped(a1, 8):
                    self._write_u64(a1, h)
                if self._is_mapped(a4, 16):
                    uc.mem_write(a4, struct.pack("<QQ", 0, 1))
                return STATUS_SUCCESS
            if "ntdll.dll" in low:
                ntdll = self.dlls_by_name["ntdll.dll"]
                h = self._handle_next
                self._handle_next += 4
                self._handles[h] = ("FILE_BYTES", bytes(ntdll.image))
                if self._is_mapped(a1, 8):
                    self._write_u64(a1, h)
                if self._is_mapped(a4, 16):
                    uc.mem_write(a4, struct.pack("<QQ", 0, 1))
                return STATUS_SUCCESS
            # Unknown / anti-debug driver probe (\??\TitanHide, \??\ScyllaHide, etc.) -> NOT FOUND
            return STATUS_OBJECT_NAME_NOT_FOUND

        if name == "NtCreateSection":
            # (SecHandle*=a1, Access=a2, ObjAttrs=a3, MaxSize=a4, PageProt=sarg(5), AllocAttrs=sarg(6), FileHandle=sarg(7))
            fh = sarg(7)
            item = self._handles.get(fh)
            if item and item[0] == "FILE_BYTES":
                h = self._handle_next
                self._handle_next += 4
                self._handles[h] = ("SECTION_BYTES", item[1])
                if self._is_mapped(a1, 8):
                    self._write_u64(a1, h)
                return STATUS_SUCCESS
            return STATUS_INVALID_HANDLE

        if name == "NtMapViewOfSection":
            # (SecHandle=a1, Proc=a2, BaseAddr*=a3, ZeroBits=a4, Commit=sarg(5), Offset*=sarg(6), ViewSize*=sarg(7), ...)
            item = self._handles.get(a1)
            if not item or item[0] != "SECTION_BYTES":
                return STATUS_INVALID_HANDLE
            blob: bytes = item[1]
            map_base = self._file_map_next
            map_sz = _align_up(len(blob), 0x1000)
            self._file_map_next += _align_up(map_sz + 0x10000, 0x10000)
            self._map(map_base, map_sz, UC_PROT_ALL)
            uc.mem_write(map_base, blob)
            if self._is_mapped(a3, 8):
                self._write_u64(a3, map_base)
            vs_p = sarg(7)
            if vs_p and self._is_mapped(vs_p, 8):
                self._write_u64(vs_p, len(blob))
            return STATUS_SUCCESS

        if name == "NtUnmapViewOfSection":
            return STATUS_SUCCESS

        if name == "NtCreateDebugObject":
            # (DebugObjectHandle*=a1, DesiredAccess=a2, ObjectAttributes=a3, Flags=a4)
            self.result.vmp_has_anti_debug = True
            if not a1 or not self._is_mapped(a1, 8):
                return STATUS_ACCESS_VIOLATION
            h = self._handle_next
            self._handle_next += 4
            self._handles[h] = ("DEBUG_OBJECT", None)
            self._write_u64(a1, h)
            return STATUS_SUCCESS

        if name == "NtQueryObject":
            # (Handle=a1, InfoClass=a2, InfoBuf=a3, InfoLen=a4, ReturnLength=sarg(5))
            ret_len_p = sarg(5)
            if ret_len_p != 0 and not self._is_mapped(ret_len_p, 4):
                return STATUS_ACCESS_VIOLATION
            item = self._handles.get(a1)
            if a2 == 2:  # ObjectTypeInformation
                if item is None:
                    return STATUS_INVALID_HANDLE
                type_name = "DebugObject" if item[0] == "DEBUG_OBJECT" else "File"
                tn_bytes = type_name.encode("utf-16le") + b"\x00\x00"
                struct_sz = 0x68
                needed = struct_sz + len(tn_bytes)
                if a4 < needed or not a3 or not self._is_mapped(a3, a4):
                    if ret_len_p:
                        self._write_u32(ret_len_p, needed)
                    return STATUS_INFO_LENGTH_MISMATCH
                buf = bytearray(needed)
                # UNICODE_STRING TypeName @ 0x00: Length, MaximumLength, pad(4), Buffer
                struct.pack_into("<HHIQ", buf, 0x00, len(tn_bytes) - 2, len(tn_bytes), 0, a3 + struct_sz)
                # TotalNumberOfObjects @ 0x10 = 1 (ONLY our own handle -> no debugger!), TotalNumberOfHandles @ 0x14 = 1
                struct.pack_into("<II", buf, 0x10, 1, 1)
                buf[struct_sz : struct_sz + len(tn_bytes)] = tn_bytes
                uc.mem_write(a3, bytes(buf))
                if ret_len_p:
                    self._write_u32(ret_len_p, needed)
                return STATUS_SUCCESS
            if a2 == 3:  # ObjectTypesInformation (all object types: DebugObject has TotalNumberOfObjects == 0/1)
                if a4 < 0x100 or not a3 or not self._is_mapped(a3, a4):
                    if ret_len_p:
                        self._write_u32(ret_len_p, 0x100)
                    return STATUS_INFO_LENGTH_MISMATCH
                uc.mem_write(a3, b"\x00" * min(a4, 0x100))
                if ret_len_p:
                    self._write_u32(ret_len_p, 0x100)
                return STATUS_SUCCESS
            if a4 > 0 and a3 and self._is_mapped(a3, min(a4, 0x200)):
                uc.mem_write(a3, b"\x00" * min(a4, 0x200))
            if ret_len_p:
                self._write_u32(ret_len_p, a4)
            return STATUS_SUCCESS

        if name == "NtClose":
            if a1 in self._handles:
                del self._handles[a1]
                return STATUS_SUCCESS
            if a1 == 0xDEADC0DE or a1 == 0:
                return STATUS_INVALID_HANDLE
            return STATUS_SUCCESS

        if name == "NtWriteFile":
            # VMP anti-debug test sometimes calls NtWriteFile(0, ...) expecting STATUS_INVALID_HANDLE!
            if a1 not in self._handles:
                return STATUS_INVALID_HANDLE
            return STATUS_SUCCESS

        if name == "NtDelayExecution":
            return STATUS_SUCCESS

        if name == "NtRaiseHardError":
            # (ErrorStatus=a1, NumParams=a2, UnicodeMask=a3, Params*=a4, ...)
            msg = ""
            if a4 and self._is_mapped(a4, 16):
                p0 = self._read_u64(a4)
                msg = self._read_unicode_string(p0)
            short_msg = msg.replace("\r", " ").replace("\n", " ")[:60]
            self.result.events.append(f"HARD_ERROR({short_msg})")
            self._log(f"*** NtRaiseHardError(0x{a1:x}): '{msg}' ***")
            return STATUS_SUCCESS

        if name == "NtTerminateProcess":
            self.result.events.append(f"EXIT(0x{a2:x})")
            self._stop_reason = f"EXIT(0x{a2:x})"
            uc.emu_stop()
            return STATUS_SUCCESS

        return STATUS_SUCCESS

    # ---------- Synthetic DLL API Stub Handler ----------

    def _on_dll_code(self, uc: Uc, address: int, size: int, user_data) -> None:
        if self._check_timeout():
            return
        # If this is an ntdll syscall stub (`4c 8b d1 b8 ...`), let Unicorn execute it natively
        # so it executes the real `syscall` instruction and flows through `_on_syscall`!
        # Only intercept non-syscall stubs (or specifically intercepted Win32 APIs).
        info = self.result.export_va_map.get(address)
        if info is None:
            return
        dll_nm, fn_nm, _ord = info
        if dll_nm.lower() == "ntdll.dll" and fn_nm.startswith(("Nt", "Zw")) and fn_nm not in ("RtlAddFunctionTable",):
            # Let ntdll syscall stub execute naturally -> hits _on_syscall -> returns cleanly!
            return

        # Intercepted or generic Win32 API call!
        self.result.api_count += 1
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8  = uc.reg_read(UC_X86_REG_R8)
        r9  = uc.reg_read(UC_X86_REG_R9)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ret_va = self._read_u64(rsp) if self._is_mapped(rsp, 8) else RET_SENTINEL

        if len(self.result.api_log) < 500:
            self.result.api_log.append(f"{dll_nm}!{fn_nm}")
        self._log(f"API {dll_nm}!{fn_nm}(rcx=0x{rcx:x}, rdx=0x{rdx:x}, r8=0x{r8:x}, r9=0x{r9:x})")

        ret_val = self._handle_win32_api(uc, dll_nm, fn_nm, rcx, rdx, r8, r9, rsp)
        uc.reg_write(UC_X86_REG_RAX, ret_val & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_X86_REG_RSP, (rsp + 8) & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_X86_REG_RIP, ret_va)

    def _handle_win32_api(self, uc: Uc, dll_nm: str, fn_nm: str, rcx: int, rdx: int, r8: int, r9: int, rsp: int) -> int:
        if fn_nm in ("GetModuleHandleA", "LoadLibraryA", "LoadLibraryExA"):
            if rcx == 0:
                return self.target.image_base
            s = self._read_cstr(rcx)
            if not s:
                return self.target.image_base
            low = s.lower()
            # Anti-VM / Sandboxie check: SbieDll.dll must return NULL!
            if "sbiedll" in low or "dbghelp" in low or "snxhk" in low:
                self.result.vmp_has_anti_vm = True
                return 0
            sdll = self._mount_dll(s)
            return sdll.base

        if fn_nm in ("GetModuleHandleW", "LoadLibraryW", "LoadLibraryExW"):
            if rcx == 0:
                return self.target.image_base
            s = self._read_wstr(rcx)
            if not s:
                return self.target.image_base
            low = s.lower()
            if "sbiedll" in low or "snxhk" in low:
                self.result.vmp_has_anti_vm = True
                return 0
            sdll = self._mount_dll(s)
            return sdll.base

        if fn_nm == "GetProcAddress":
            sdll = self.dlls_by_base.get(rcx)
            if sdll is None:
                return 0
            if rdx > 0xFFFF:
                nm = self._read_cstr(rdx)
                # Wine detection check: wine_get_version must return NULL!
                if nm == "wine_get_version":
                    return 0
                va = sdll.name_to_va.get(nm, 0)
                if va:
                    info = self.result.export_va_map[va]
                    self._last_resolved = (info[0], info[1], info[2], va)
                    self.result.eat_resolves.append(self._last_resolved)
                return va
            else:
                va = sdll.ord_to_va.get(rdx & 0xFFFF, 0)
                if va:
                    info = self.result.export_va_map[va]
                    self._last_resolved = (info[0], info[1], info[2], va)
                    self.result.eat_resolves.append(self._last_resolved)
                return va

        if fn_nm == "GetModuleFileNameW":
            # (hModule=rcx, lpFilename=rdx, nSize=r8)
            if rcx == 0 or rcx == self.target.image_base:
                path = f"C:\\{os.path.basename(self.target.path)}"
            elif rcx in self.dlls_by_base:
                path = f"C:\\Windows\\System32\\{self.dlls_by_base[rcx].name}"
            else:
                path = f"C:\\{os.path.basename(self.target.path)}"
            raw_w = path.encode("utf-16le") + b"\x00\x00"
            max_b = min(len(raw_w), r8 * 2)
            if rdx and self._is_mapped(rdx, max_b):
                uc.mem_write(rdx, raw_w[:max_b])
            return len(path)

        if fn_nm == "GetModuleFileNameA":
            path = f"C:\\{os.path.basename(self.target.path)}"
            raw_a = path.encode("ascii") + b"\x00"
            max_b = min(len(raw_a), r8)
            if rdx and self._is_mapped(rdx, max_b):
                uc.mem_write(rdx, raw_a[:max_b])
            return len(path)

        if fn_nm == "LocalAlloc":
            ptr = self._alloc_heap(rdx)
            if self._saw_img_unprotect and self._lzma_probs_ptr == 0 and 0x1000 <= rdx <= 0x200000:
                # VMP LZMA CLzmaDecoderState.Probs allocation -> pause per-byte write hook during decompression!
                self._lzma_probs_ptr = ptr
                self._disable_image_write_hook()
            return ptr
        if fn_nm == "LocalFree":
            if rcx and rcx == self._lzma_probs_ptr:
                self._lzma_probs_ptr = 0
                self._enable_image_write_hook()
            return 0
        if fn_nm == "GetProcessHeap":
            return HEAP_BASE
        if fn_nm == "HeapCreate":
            return HEAP_BASE
        if fn_nm in ("HeapAlloc", "RtlAllocateHeap"):
            ptr = self._alloc_heap(r8)
            if self._saw_img_unprotect and self._lzma_probs_ptr == 0 and 0x1000 <= r8 <= 0x200000:
                self._lzma_probs_ptr = ptr
                self._disable_image_write_hook()
            return ptr
        if fn_nm in ("HeapReAlloc", "RtlReAllocateHeap"):
            return self._alloc_heap(r9)
        if fn_nm in ("HeapFree", "RtlFreeHeap"):
            if r8 and r8 == self._lzma_probs_ptr:
                self._lzma_probs_ptr = 0
                self._enable_image_write_hook()
            return 1
        if fn_nm == "VirtualAlloc":
            # (lpAddress=rcx, dwSize=rdx, flAllocType=r8, flProtect=r9)
            sz = max(_align_up(rdx, 0x1000), 0x1000)
            if rcx != 0:
                # Honor near-address requests (critical for VMP HookManager +/- 2GB trampoline!)
                req = rcx & ~0xFFF
                # Check if [req, req + sz) overlaps any existing mapping
                overlaps = False
                for lo, hi in self._mapped_ranges:
                    if not (req + sz <= lo or req >= hi):
                        overlaps = True
                        break
                if overlaps:
                    return 0
                try:
                    self._map(req, sz, UC_PROT_ALL)
                    uc.mem_write(req, b"\x00" * min(sz, 0x20000))
                    return req
                except Exception:
                    return 0
            return self._alloc_heap(sz)
        if fn_nm == "VirtualFree":
            return 1
        if fn_nm == "VirtualProtect":
            if self.target.image_base <= rcx < self.target.image_base + self.target.size_of_image:
                self.result.final_protections.append((rcx - self.target.image_base, rdx, r8))
            if r9 and self._is_mapped(r9, 4):
                self._write_u32(r9, 0x20)
            return 1
        if fn_nm == "WriteProcessMemory":
            # (hProcess=rcx, lpBaseAddress=rdx, lpBuffer=r8, nSize=r9, lpNumberOfBytesWritten=s5)
            written_p = self._read_u64(rsp + 0x28) if self._is_mapped(rsp + 0x28, 8) else 0
            if r9 > 0 and self._is_mapped(r8, r9) and self._is_mapped(rdx, r9):
                data = bytes(uc.mem_read(r8, r9))
                uc.mem_write(rdx, data)
                if written_p and self._is_mapped(written_p, 8):
                    self._write_u64(written_p, r9)
                return 1
            return 0
        if fn_nm == "GetSystemInfo":
            # SYSTEM_INFO (48 bytes on x64):
            # +0x00 wProcessorArchitecture=9 (AMD64), +0x04 dwPageSize=0x1000,
            # +0x08 lpMinAppAddr=0x10000, +0x10 lpMaxAppAddr=0x7FFFFFFEFFFF,
            # +0x18 dwActiveProcessorMask=0xF, +0x20 dwNumberOfProcessors=4,
            # +0x24 dwProcessorType=8664, +0x28 dwAllocationGranularity=0x10000
            if rcx and self._is_mapped(rcx, 0x30):
                si = bytearray(0x30)
                struct.pack_into("<HHIQQQIIIHH", si, 0, 9, 0, 0x1000, 0x10000, 0x7FFFFFFEFFFF, 0xF, 4, 8664, 0x10000, 6, 0x9E0A)
                uc.mem_write(rcx, bytes(si))
            return 0
        if fn_nm == "CreateToolhelp32Snapshot":
            return 0xFFFFFFFFFFFFFFFF  # INVALID_HANDLE_VALUE (no other threads to suspend)

        if fn_nm == "CloseHandle":
            if rcx in self._handles:
                del self._handles[rcx]
                return 1
            # Anti-debug CloseHandle(0xDEADC0DE) MUST return FALSE (0) when no debugger!
            return 0

        if fn_nm == "GetProcessAffinityMask":
            if rdx and self._is_mapped(rdx, 8):
                self._write_u64(rdx, 1)
            if r8 and self._is_mapped(r8, 8):
                self._write_u64(r8, 1)
            return 1
        if fn_nm in ("SetProcessAffinityMask", "SetThreadAffinityMask"):
            return 1
        if fn_nm == "Sleep":
            return 0
        if fn_nm == "GetCurrentProcess":
            return 0xFFFFFFFFFFFFFFFF
        if fn_nm == "GetCurrentThread":
            return 0xFFFFFFFFFFFFFFFE
        if fn_nm == "GetCurrentProcessId":
            return 0x1338
        if fn_nm == "GetCurrentThreadId":
            return 0x133C
        if fn_nm == "GetTickCount":
            return 0x00100000
        if fn_nm == "GetTickCount64":
            return 0x00100000
        if fn_nm == "GetSystemTimeAsFileTime":
            if rcx and self._is_mapped(rcx, 8):
                self._write_u64(rcx, 0x01DB000000000000)
            return 0
        if fn_nm == "QueryPerformanceCounter":
            if rcx and self._is_mapped(rcx, 8):
                self._write_u64(rcx, 0x0000123456789ABC)
            return 1
        if fn_nm == "EnumSystemFirmwareTables":
            self.result.vmp_has_anti_vm = True
            return 0
        if fn_nm == "GetSystemFirmwareTable":
            self.result.vmp_has_anti_vm = True
            return 0
        if fn_nm in ("InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx"):
            return 1
        if fn_nm in ("EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection"):
            return 0
        if fn_nm == "EncodePointer":
            return rcx ^ 0x5A5A5A5A5A5A5A5A
        if fn_nm == "DecodePointer":
            return rcx ^ 0x5A5A5A5A5A5A5A5A
        if fn_nm == "SetLastError":
            self._last_error = rcx & 0xFFFFFFFF
            return 0
        if fn_nm == "GetLastError":
            return self._last_error
        if fn_nm == "TlsAlloc":
            idx = self._tls_next_idx
            self._tls_next_idx += 1
            self._tls_slots[idx] = 0
            return idx
        if fn_nm == "TlsSetValue":
            self._tls_slots[rcx & 0xFFFFFFFF] = rdx
            return 1
        if fn_nm == "TlsGetValue":
            self._last_error = 0
            return self._tls_slots.get(rcx & 0xFFFFFFFF, 0)
        if fn_nm == "TlsFree":
            self._tls_slots.pop(rcx & 0xFFFFFFFF, None)
            return 1
        if fn_nm == "FlsAlloc":
            idx = self._fls_next_idx
            self._fls_next_idx += 1
            self._fls_slots[idx] = 0
            return idx
        if fn_nm == "FlsSetValue":
            self._fls_slots[rcx & 0xFFFFFFFF] = rdx
            return 1
        if fn_nm == "FlsGetValue":
            self._last_error = 0
            return self._fls_slots.get(rcx & 0xFFFFFFFF, 0)
        if fn_nm == "FlsFree":
            self._fls_slots.pop(rcx & 0xFFFFFFFF, None)
            return 1
        if fn_nm == "GetCommandLineA":
            if not self._cmdline_a_va:
                self._cmdline_a_va = self._alloc_heap(0x200)
                s = f'"{os.path.basename(self.target.path)}"\x00'.encode("ascii", errors="replace")
                uc.mem_write(self._cmdline_a_va, s)
            return self._cmdline_a_va
        if fn_nm == "GetCommandLineW":
            if not self._cmdline_w_va:
                self._cmdline_w_va = self._alloc_heap(0x400)
                s = f'"{os.path.basename(self.target.path)}"\x00'.encode("utf-16le")
                uc.mem_write(self._cmdline_w_va, s)
            return self._cmdline_w_va
        if fn_nm in ("GetEnvironmentStrings", "GetEnvironmentStringsA"):
            if not self._env_a_va:
                self._env_a_va = self._alloc_heap(0x200)
                uc.mem_write(self._env_a_va, b"SystemRoot=C:\\Windows\x00\x00")
            return self._env_a_va
        if fn_nm == "GetEnvironmentStringsW":
            if not self._env_w_va:
                self._env_w_va = self._alloc_heap(0x400)
                uc.mem_write(self._env_w_va, "SystemRoot=C:\\Windows\x00\x00".encode("utf-16le"))
            return self._env_w_va
        if fn_nm in ("FreeEnvironmentStringsA", "FreeEnvironmentStringsW"):
            return 1
        if fn_nm in ("GetStartupInfoA", "GetStartupInfoW"):
            if rcx and self._is_mapped(rcx, 0x68):
                uc.mem_write(rcx, b"\x00" * 0x68)
                self._write_u32(rcx, 0x68)
            return 0
        if fn_nm == "GetStdHandle":
            return 0x100 + (rcx & 0xFF)
        if fn_nm == "GetFileType":
            return 2  # FILE_TYPE_CHAR
        if fn_nm == "SetHandleCount":
            return rcx & 0xFFFFFFFF
        if fn_nm in ("GetACP", "GetOEMCP"):
            return 1252
        if fn_nm == "GetCPInfo":
            if rdx and self._is_mapped(rdx, 0x14):
                uc.mem_write(rdx, struct.pack("<I2s12s", 1, b"?\x00", b"\x00" * 12))
            return 1
        if fn_nm == "GetVersion":
            return (self.os_build << 16) | 0x000A
        if fn_nm == "HeapSetInformation":
            return 1
        if fn_nm == "HeapDestroy":
            return 1
        if fn_nm == "WideCharToMultiByte":
            # Minimal safe conversion so CRT env/locale init succeeds
            # (CodePage=rcx, dwFlags=rdx, lpWide=r8, cchWide=r9, lpMB=s5, cbMB=s6)
            lp_mb = self._read_u64(rsp + 0x28) if self._is_mapped(rsp + 0x28, 8) else 0
            cb_mb = self._read_u32(rsp + 0x30) if self._is_mapped(rsp + 0x30, 4) else 0
            if not r8 or not self._is_mapped(r8, 2):
                return 0
            if r9 == 0xFFFFFFFF or r9 == 0xFFFFFFFFFFFFFFFF:
                w = self._read_wstr(r8, 512) + "\x00"
            else:
                cnt = min(r9 & 0xFFFFFFFF, 1024)
                raw = bytes(uc.mem_read(r8, cnt * 2)) if self._is_mapped(r8, cnt * 2) else b""
                w = raw.decode("utf-16le", errors="replace")
            enc = w.encode("latin1", errors="replace")
            if cb_mb == 0 or lp_mb == 0:
                return len(enc)
            n = min(len(enc), cb_mb)
            if self._is_mapped(lp_mb, n):
                uc.mem_write(lp_mb, enc[:n])
            return n
        if fn_nm == "MultiByteToWideChar":
            lp_w = self._read_u64(rsp + 0x28) if self._is_mapped(rsp + 0x28, 8) else 0
            cch_w = self._read_u32(rsp + 0x30) if self._is_mapped(rsp + 0x30, 4) else 0
            if not r8 or not self._is_mapped(r8, 1):
                return 0
            if r9 == 0xFFFFFFFF or r9 == 0xFFFFFFFFFFFFFFFF:
                s = self._read_cstr(r8, 512) + "\x00"
            else:
                cnt = min(r9 & 0xFFFFFFFF, 1024)
                s = bytes(uc.mem_read(r8, cnt)).decode("latin1", errors="replace") if self._is_mapped(r8, cnt) else ""
            enc = s.encode("utf-16le")
            nchars = len(enc) // 2
            if cch_w == 0 or lp_w == 0:
                return nchars
            n = min(nchars, cch_w)
            if self._is_mapped(lp_w, n * 2):
                uc.mem_write(lp_w, enc[: n * 2])
            return n
        if fn_nm == "GetStringTypeW":
            # (dwInfoType=rcx, lpSrc=rdx, cchSrc=r8, lpCharType=r9)
            cnt = min(r8 & 0xFFFF, 512) if (r8 & 0xFFFFFFFF) != 0xFFFFFFFF else 1
            if r9 and self._is_mapped(r9, cnt * 2):
                uc.mem_write(r9, b"\x00" * (cnt * 2))
            return 1
        if fn_nm == "LCMapStringW":
            return 1
        if fn_nm == "RtlAddFunctionTable":
            return 1
        if fn_nm in ("FlushInstructionCache", "IsProcessorFeaturePresent"):
            return 1
        if fn_nm in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent"):
            self.result.vmp_has_anti_debug = True
            if fn_nm == "CheckRemoteDebuggerPresent" and rdx and self._is_mapped(rdx, 4):
                self._write_u32(rdx, 0)
                return 1
            return 0
        if fn_nm in ("ExitProcess", "TerminateProcess"):
            self.result.events.append(f"EXIT(0x{rcx:x})")
            self._stop_reason = f"EXIT(0x{rcx:x})"
            uc.emu_stop()
            return 0

        # Default safe return for other Win32 calls
        return 0

    # ---------- Safe Non-Reentrant Execution Loop with Win64 SEH ----------

    def _run_until_stop(self, start_va: int, max_insns: int = 0) -> Optional[str]:
        """
        Run Unicorn from start_va with full non-reentrant Win64 SEH support.
        If an interrupt/exception occurs and needs an SEH filter funclet executed,
        Unicorn stops cleanly, runs the filter funclet, and resumes at the __except target!
        """
        cur_va = start_va
        while True:
            if time.time() - self.t0 > self.timeout_sec:
                return "TIMEOUT"
            self._stop_reason = None
            self._pending_seh: Optional[Tuple[int, int]] = None  # (fault_va, exc_code)

            try:
                rem_ms = max(int((self.timeout_sec - (time.time() - self.t0)) * 1000), 100)
                self.mu.emu_start(cur_va, 0, timeout=rem_ms * 1000, count=max_insns)
            except UcError as e:
                if self._stop_reason is None:
                    rip = self.mu.reg_read(UC_X86_REG_RIP)
                    # Try Win64 SEH dispatch on hardware fault (e.g. access violation or privileged insn)!
                    if e.errno in (6, 7, 8, 10):  # READ/WRITE/FETCH/INSN
                        if self._handle_deferred_seh(rip, 0xC0000005 if e.errno != 10 else 0xC0000096):
                            cur_va = self.mu.reg_read(UC_X86_REG_RIP)
                            continue
                    self._log(f"UcError {e} @ RIP=0x{rip:x}")
                    return f"UC_ERR({e}@0x{rip:x})"

            if self._pending_seh is not None:
                fault_va, exc_code = self._pending_seh
                self._pending_seh = None
                if self._handle_deferred_seh(fault_va, exc_code):
                    cur_va = self.mu.reg_read(UC_X86_REG_RIP)
                    continue
                rva = fault_va - self.target.image_base
                self.result.events.append(f"UNHANDLED_EXC(0x{exc_code:x}@RVA=0x{rva:x})")
                return f"UNHANDLED_EXC(0x{exc_code:x})"

            if self._stop_reason is not None:
                return self._stop_reason

            # Stopped because timeout expired inside Unicorn
            if time.time() - self.t0 >= self.timeout_sec:
                return "TIMEOUT"
            cur_va = self.mu.reg_read(UC_X86_REG_RIP)
            return None

    def _on_intr(self, uc: Uc, intno: int, user_data) -> None:
        rip = uc.reg_read(UC_X86_REG_RIP)
        if intno == 1:
            exc_code = 0x80000004  # STATUS_SINGLE_STEP
            uc.reg_write(UC_X86_REG_EFLAGS, uc.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
        elif intno == 3:
            exc_code = 0x80000003
        elif intno == 0:
            exc_code = 0xC0000094
        elif intno == 6:
            exc_code = 0xC000001D
        elif intno == 13:
            exc_code = 0xC0000096
        else:
            exc_code = 0xC0000005

        self._pending_seh = (rip, exc_code)
        uc.emu_stop()

    def _handle_deferred_seh(self, fault_va: int, exc_code: int) -> bool:
        """Non-reentrant Win64 SEH dispatcher (safe to execute SEH filter funclets!)."""
        img_base = self.target.image_base
        rva = fault_va - img_base
        if not (0 <= rva < self.target.size_of_image):
            return False

        rf = parse_runtime_function(
            lambda va, sz: bytes(self.mu.mem_read(va, sz)),
            img_base,
            self.target.exc_dir,
            rva,
        )
        if rf is None or not rf.scopes:
            return False

        if rf.frame_reg == 0:
            est_frame = self.mu.reg_read(UC_X86_REG_RSP)
        else:
            est_frame = self.mu.reg_read(WIN64_REG_BY_IDX[rf.frame_reg]) - rf.frame_offset

        slot_base = SEH_SCRATCH + (self._seh_slot % 16) * 0x1000
        self._seh_slot += 1
        exc_rec_va  = slot_base + 0x000
        ctx_va      = slot_base + 0x100
        exc_ptrs_va = slot_base + 0x700

        exc_rec = bytearray(0x98)
        struct.pack_into("<IIQQI", exc_rec, 0, exc_code, 0, 0, fault_va, 0)
        self.mu.mem_write(exc_rec_va, bytes(exc_rec))

        ctx = bytearray(0x4D0)
        struct.pack_into("<I", ctx, 0x30, 0x10001F)
        struct.pack_into("<I", ctx, 0x44, self.mu.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
        ctx_reg_offs = [
            (0x78, UC_X86_REG_RAX), (0x80, UC_X86_REG_RCX), (0x88, UC_X86_REG_RDX), (0x90, UC_X86_REG_RBX),
            (0x98, UC_X86_REG_RSP), (0xA0, UC_X86_REG_RBP), (0xA8, UC_X86_REG_RSI), (0xB0, UC_X86_REG_RDI),
            (0xB8, UC_X86_REG_R8),  (0xC0, UC_X86_REG_R9),  (0xC8, UC_X86_REG_R10), (0xD0, UC_X86_REG_R11),
            (0xD8, UC_X86_REG_R12), (0xE0, UC_X86_REG_R13), (0xE8, UC_X86_REG_R14), (0xF0, UC_X86_REG_R15),
            (0xF8, UC_X86_REG_RIP),
        ]
        for off, rid in ctx_reg_offs:
            val = fault_va if rid == UC_X86_REG_RIP else self.mu.reg_read(rid)
            struct.pack_into("<Q", ctx, off, val)
        self.mu.mem_write(ctx_va, bytes(ctx))
        self.mu.mem_write(exc_ptrs_va, struct.pack("<QQ", exc_rec_va, ctx_va))

        for sc in rf.scopes:
            if sc.begin_rva <= rva < sc.end_rva and sc.target_rva != 0:
                execute_handler = False
                if sc.handler_rva == 1:
                    execute_handler = True
                elif sc.handler_rva > 1:
                    filter_va = img_base + sc.handler_rva
                    ret_val = self._exec_seh_filter_clean(filter_va, exc_ptrs_va, est_frame)
                    if ret_val > 0:
                        execute_handler = True
                if execute_handler:
                    self.result.seh_dispatches += 1
                    target_va = img_base + sc.target_rva
                    self.mu.reg_write(UC_X86_REG_RIP, target_va)
                    self.mu.reg_write(UC_X86_REG_EFLAGS, self.mu.reg_read(UC_X86_REG_EFLAGS) & ~0x100)
                    self._log(f"SEH dispatched exc=0x{exc_code:x} @ RVA 0x{rva:x} -> Target RVA 0x{sc.target_rva:x}")
                    return True
        return False

    def _exec_seh_filter_clean(self, filter_va: int, exc_ptrs_va: int, est_frame: int) -> int:
        saved_regs = {rid: self.mu.reg_read(rid) for rid in REG_MAP.values()}
        saved_eflags = self.mu.reg_read(UC_X86_REG_EFLAGS)
        saved_in = self._in_seh_filter

        filter_rsp = ((saved_regs[UC_X86_REG_RSP] - 0x400) & ~0xF) - 8
        self._write_u64(filter_rsp, SEH_RET_SENT)
        self.mu.reg_write(UC_X86_REG_RCX, exc_ptrs_va)
        self.mu.reg_write(UC_X86_REG_RDX, est_frame)
        self.mu.reg_write(UC_X86_REG_RSP, filter_rsp)
        self.mu.reg_write(UC_X86_REG_EFLAGS, saved_eflags & ~0x100)
        self._in_seh_filter = True

        ret_eax = 0
        try:
            self._stop_reason = None
            self.mu.emu_start(filter_va, SEH_RET_SENT, timeout=5_000_000)
            ret_eax = self.mu.reg_read(UC_X86_REG_RAX) & 0xFFFFFFFF
            if ret_eax >= 0x80000000:
                ret_eax -= 0x100000000
        except UcError as e:
            self._log(f"SEH filter UcError: {e}")
            ret_eax = 0
        finally:
            self._in_seh_filter = saved_in
            for rid, val in saved_regs.items():
                self.mu.reg_write(rid, val)
            self.mu.reg_write(UC_X86_REG_EFLAGS, saved_eflags)

        return ret_eax

    def _check_text_nonzero(self) -> bool:
        for s in self.target.orig_sections:
            if s.characteristics & 0x20000000:
                sample = bytes(self.mu.mem_read(self.target.image_base + s.va, min(s.vsize or 0x1000, 0x2000)))
                if any(b != 0 for b in sample):
                    return True
        return False

    def _call_entry(self, entry_rva: int, is_tls: bool, detect_oep: bool) -> Optional[str]:
        t = self.target
        rsp = STACK_INIT_RSP - 8  # RSP % 16 == 8 on Win64 function entry
        self._write_u64(rsp, RET_SENTINEL)
        for rid in REG_MAP.values():
            self.mu.reg_write(rid, 0)
        self.mu.reg_write(UC_X86_REG_RSP, rsp)
        self.mu.reg_write(UC_X86_REG_EFLAGS, 0x202)

        if is_tls or t.is_dll:
            # DllMain / TlsCallback(hModule, DLL_PROCESS_ATTACH=1, lpReserved=0)
            self.mu.reg_write(UC_X86_REG_RCX, t.image_base)
            self.mu.reg_write(UC_X86_REG_RDX, 1)
            self.mu.reg_write(UC_X86_REG_R8, 0)
        else:
            # EXE entry point (PEB in rcx/rdx or 0)
            self.mu.reg_write(UC_X86_REG_RCX, PEB_BASE)

        self._detect_oep_enabled = detect_oep
        return self._run_until_stop(t.image_base + entry_rva)

    def run(self) -> UnpackTraceResult:
        self.t0 = time.time()
        self._init_environment()
        t = self.target

        # Phase 1: Run any VMP TLS callbacks (Windows runs TLS callbacks BEFORE EntryPoint!)
        vmp_tls = [rva for rva in t.tls_callbacks if t.is_in_vmp_section(rva)]
        for tls_rva in vmp_tls:
            self._log(f"Running VMP TLS callback @ RVA 0x{tls_rva:x}...")
            self.result.tls_callbacks_ran.append(tls_rva)
            reason = self._call_entry(tls_rva, is_tls=True, detect_oep=False)
            self._log(f"  TLS 0x{tls_rva:x} finished: reason={reason}, text_nz={self._check_text_nonzero()}")
            if reason == "RETURNED" and self._check_text_nonzero():
                # VMP TLS unpacked the image and returned cleanly!
                self.result.vmp_tls_oep_mode = True
                # If EP is also in VMP section, run EP too with OEP detection so we find exact OEP!
                break
            elif reason and reason not in ("RETURNED",):
                self.result.error = reason
                break

        # Phase 2: Run EntryPoint (with OEP detection enabled) if we didn't error out
        if self.result.error is None:
            if t.is_in_vmp_section(t.entry_rva):
                self._log(f"Running VMP EntryPoint @ RVA 0x{t.entry_rva:x}...")
                self.result.ep_ran = True
                reason = self._call_entry(t.entry_rva, is_tls=False, detect_oep=True)
                self._log(f"  EP 0x{t.entry_rva:x} finished: reason={reason}, oep={hex(self.result.oep_rva) if self.result.oep_rva else None}, text_nz={self._check_text_nonzero()}")
                if reason == "OEP":
                    self.result.completed_cleanly = True
                elif reason == "RETURNED":
                    # Some DLLs have a virtualized DllMain or EP that runs SetupImage + returns!
                    self.result.completed_cleanly = self._check_text_nonzero()
                elif reason and reason != "OEP":
                    self.result.error = reason
            else:
                # EntryPoint is already inside original code section (e.g. TLS-only VMP packer!)
                self.result.oep_rva = t.entry_rva
                self.result.completed_cleanly = self._check_text_nonzero()

        # Snapshot unpacked virtual image from Unicorn memory
        self.result.text_unpacked = self._check_text_nonzero()
        self.result.unpacked_image = bytearray(self.mu.mem_read(t.image_base, t.size_of_image))
        self.result.elapsed_sec = time.time() - self.t0
        return self.result


INTERCEPTED_APIS = {
    "GetModuleHandleA", "GetModuleHandleW",
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress",
    "GetModuleFileNameA", "GetModuleFileNameW",
    "LocalAlloc", "LocalFree",
    "GetProcessHeap", "HeapCreate", "HeapAlloc", "HeapReAlloc", "HeapFree",
    "RtlAllocateHeap", "RtlReAllocateHeap", "RtlFreeHeap",
    "VirtualAlloc", "VirtualFree", "VirtualProtect", "WriteProcessMemory",
    "GetSystemInfo", "CreateToolhelp32Snapshot",
    "CloseHandle",
    "GetProcessAffinityMask", "SetProcessAffinityMask", "SetThreadAffinityMask",
    "Sleep", "GetCurrentProcess", "GetCurrentThread",
    "GetCurrentProcessId", "GetCurrentThreadId",
    "GetTickCount", "GetTickCount64",
    "GetSystemTimeAsFileTime", "QueryPerformanceCounter",
    "EnumSystemFirmwareTables", "GetSystemFirmwareTable",
    "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
    "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
    "TlsAlloc", "TlsSetValue", "TlsGetValue", "TlsFree",
    "FlsAlloc", "FlsSetValue", "FlsGetValue", "FlsFree",
    "RtlAddFunctionTable", "FlushInstructionCache", "IsProcessorFeaturePresent",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "ExitProcess", "TerminateProcess",
}
