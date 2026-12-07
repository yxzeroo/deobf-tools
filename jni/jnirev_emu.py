"""
Layer 1: jnirev_emu.py — Generic Offline Unicorn x86-64 Mock-JVM / JNIEnv Emulator.

Works across ANY unpacked JNI native DLL (JNIC v2/v3/v4, antiLeak, NativeObfuscator,
custom C++ JNI, or custom native VMs) because all Java interaction crosses the fixed
233-slot JNINativeInterface_ vtable!

Capabilities:
  1. Loads any PE64 DLL + optional companion JAR (never executes on host OS).
  2. Builds a full 233-slot fake JNIEnv* + 8-slot fake JavaVM* + Win32/CRT stubs.
  3. Automatically watches .data/.bss writes of returned jclass/jmethodID/jfieldID
     handles -> discovers global JNI handle tables with zero protector assumptions!
  4. Intercepts RegisterNatives, DefineClass (auto-dumps hidden .class payloads!),
     FindClass, Get[Static]{Method,Field}ID, NewStringUTF, Call*Method*, Get/Set*Field,
     NewObject*, and produces both:
       - jni_session.json (universal contract for Layer 2 IDA & Layer 3 Lifter)
       - Java-level call traces of arbitrary native methods (even through native VMs!)

Usage:
  python jnirev_emu.py probe  <dll> [--jar <jar>] [--out <jni_session.json>] [--dump-dir <dir>]
  python jnirev_emu.py trace  <dll> --rva <hex> [--desc <jvmDesc>] [--static] [--this <cls>] [--jar <jar>] [--session <json>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import pefile
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_64,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_REG_GS_BASE,
    UC_X86_REG_RAX,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_XMM0,
    UC_X86_REG_XMM1,
    UC_X86_REG_XMM2,
    UC_X86_REG_XMM3,
)

from jni_abi import (
    JAVA_VM_SLOTS,
    JNI_ENV_SLOTS,
    demangle_jni_export,
    detect_jni_thunks_in_pe,
    parse_method_desc,
    scan_clinit_loader_ids,
    scan_jar_natives,
    scan_static_registernatives,
)


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


class MockJavaObject:
    def __init__(self, handle: int, kind: str, cls: str, detail: Any = None):
        self.handle = handle
        self.kind = kind          # "class" | "method" | "field" | "string" | "array" | "object" | "symbolic"
        self.cls = cls
        self.detail = detail      # str / dict / list
        self.fields: Dict[str, Any] = {}

    def short(self) -> str:
        if self.kind == "class":
            return f"class<{self.cls}>"
        if self.kind == "string":
            return repr(self.detail)
        if self.kind == "method":
            d = self.detail
            return f"{d['cls']}.{d['name']}{d['desc']}"
        if self.kind == "field":
            d = self.detail
            return f"{d['cls']}.{d['name']}:{d['desc']}"
        if self.kind == "array":
            return f"{self.cls}[len={len(self.detail)}]"
        if self.kind == "symbolic":
            return str(self.detail)
        return f"obj#{self.handle & 0xFFFF:x}<{self.cls}>"


class JniMockJvm:
    """Generic Unicorn x86-64 PE loader + 233-slot fake JNIEnv + Win32/CRT stubs."""

    # Fixed high virtual memory regions (well clear of standard 0x180000000 DLL imageBase)
    STACK_BASE   = 0x0000_0000_6000_0000
    STACK_SIZE   = 0x0020_0000            # 2 MiB stack
    HEAP_BASE    = 0x0000_0000_7000_0000
    HEAP_SIZE    = 0x0200_0000            # 32 MiB bump allocator heap
    STUB_BASE    = 0x0000_0000_7F00_0000  # JNIEnv / JavaVM / IAT stubs
    STUB_SIZE    = 0x0010_0000
    TEB_BASE     = 0x0000_0000_7E00_0000  # Minimal fake TEB/PEB/GS area
    TEB_SIZE     = 0x0001_0000
    SENTINEL_RET = 0x0000_0000_7F0F_FFF0  # Clean return stop address

    # Mapped HotSpot-compatible handle pool:
    # Every jclass/jobject handle is a valid pointer to a mock oop* (so fast-path HotSpot
    # JNI handle dereferences like `and rcx,-4; mov rax,[rcx]; mov rax,[rax+off]` never fault!),
    # and every jfieldID handle has a valid small field offset at [fid+0x10].
    HANDLE_POOL_BASE = 0x0000_0000_5000_0000
    HANDLE_POOL_SIZE = 0x0200_0000            # 32 MiB mapped mock-handle + mock-oop arena
    HANDLE_CLS_BASE  = 0x0000_0000_5000_0000
    HANDLE_MID_BASE  = 0x0000_0000_5040_0000
    HANDLE_FID_BASE  = 0x0000_0000_5080_0000
    HANDLE_OBJ_BASE  = 0x0000_0000_50C0_0000
    MOCK_OOP_BASE    = 0x0000_0000_5100_0000

    def __init__(self, dll_path: str, jar_path: Optional[str] = None, dump_dir: Optional[str] = None):
        self.dll_path = os.path.abspath(dll_path)
        self.jar_path = os.path.abspath(jar_path) if jar_path else None
        self.dump_dir = dump_dir

        self.pe = pefile.PE(self.dll_path, fast_load=False)
        self.img_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.img_size = align_up(self.pe.OPTIONAL_HEADER.SizeOfImage, 0x1000)
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)

        self.heap_ptr = self.HEAP_BASE
        self.stub_ptr = self.STUB_BASE + 0x6000  # 0x0000..0x6000 reserved for fake JavaThread + JNIEnv + JavaVM vtables
        self.stub_handlers: Dict[int, Callable[[], None]] = {}

        # Writable PE data sections (for global handle write-watchpoint!)
        self.data_ranges: List[Tuple[int, int]] = []

        # Mock JVM registries (HotSpot-faithful ABI:
        #   - jclass/jobject handle -> pointer to oop* in HANDLE_*_BASE
        #   - instance jfieldID     -> HotSpot encoded `(offset << 2) | 2`
        #   - static jfieldID       -> HotSpot `JNIid*` struct with offset at `+0x10`
        #   - array oop             -> `[mark(8), narrowKlass(4), length(4), elems...]`
        #   - JavaThread            -> `[jnienv_ptr - 0x4000 .. jnienv_ptr]` with `_pending_exception` at `-0x100`)
        self.next_cls = self.HANDLE_CLS_BASE + 0x40
        self.next_mid = self.HANDLE_MID_BASE + 0x40
        self.next_fid = self.HANDLE_FID_BASE + 0x40
        self.next_obj = self.HANDLE_OBJ_BASE + 0x40
        self.next_oop = self.MOCK_OOP_BASE + 0x100
        self.next_inst_off = 0x10
        self.next_stat_off = 0x60
        self.next_klass_id = 0x1000
        self.klass_by_name: Dict[str, Tuple[int, int]] = {}  # cls -> (narrow_id, klass_ptr)
        self.pending_exception: int = 0
        self.vmstructs_syms: Dict[str, int] = {}

        self.objects: Dict[int, MockJavaObject] = {}
        self.cls_by_name: Dict[str, int] = {}
        self.mid_by_key: Dict[Tuple[str, str, str, bool], int] = {}
        self.fid_by_key: Dict[Tuple[str, str, str, bool], int] = {}
        self.static_fields: Dict[Tuple[str, str], Any] = {}
        self.tls_slots: Dict[int, int] = {}
        self.next_tls = 1

        # Captured reverse-engineering discoveries
        self.registered_natives: List[dict] = []
        self.defined_classes: List[dict] = []
        self.global_handles: Dict[int, dict] = {}   # addr -> {"kind", "cls", "name", "desc", ...}
        self.find_classes: Set[str] = set()
        self.strings_created: List[str] = []
        self.trace_events: List[str] = []
        self.trace_enabled: bool = False
        self.watched_handles: Set[int] = set()
        self.unhandled_imports: Set[str] = set()
        self.exports: Dict[str, int] = {}           # name -> VA
        self.jar_natives: Dict[str, List[dict]] = scan_jar_natives(self.jar_path) if self.jar_path else {}
        self.jar_loader_ids: Dict[str, List[Tuple[str, int]]] = scan_clinit_loader_ids(self.jar_path) if self.jar_path else {}
        self.default_direct_buf: Optional[Tuple[int, int]] = None
        self.resolved_getters: Dict[str, dict] = {} # VA -> {"kind", "cls", "detail"} for lazy cache getters!

        self._init_memory()
        self._init_jni_tables()
        self._init_hotspot_vmstructs()
        self._init_imports()
        self._install_hooks()
        self._maybe_load_jar_direct_buffer()

    def _maybe_load_jar_direct_buffer(self) -> None:
        """
        Generic support for JNI loaders that pass an embedded JAR data blob via a
        java.nio.ByteBuffer static field (accessed via GetDirectBufferAddress).
        Loads the largest non-class binary resource from the companion JAR if present.
        """
        if not self.jar_path or not os.path.exists(self.jar_path):
            return
        import zipfile
        best = None
        try:
            with zipfile.ZipFile(self.jar_path) as zf:
                for info in zf.infolist():
                    if info.is_dir() or info.filename.endswith((".class", ".png", ".ogg", ".wav", ".ttf", ".otf", ".json", ".txt", ".xml", ".MF")):
                        continue
                    if 64 <= info.file_size <= 8 * 1024 * 1024:
                        if best is None or info.file_size > best.file_size:
                            best = info
                if best is not None:
                    data = zf.read(best.filename)
                    p = self.alloc(len(data), align=16)
                    self.mu.mem_write(p, data)
                    self.default_direct_buf = (p, len(data))
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Memory & PE mapping
    # ------------------------------------------------------------------
    def _init_memory(self) -> None:
        self.mu.mem_map(self.img_base, self.img_size)
        raw = open(self.dll_path, "rb").read()
        hdr_sz = min(self.pe.OPTIONAL_HEADER.SizeOfHeaders, len(raw))
        self.mu.mem_write(self.img_base, raw[:hdr_sz])
        for sec in self.pe.sections:
            va = self.img_base + sec.VirtualAddress
            data = sec.get_data()
            if data:
                self.mu.mem_write(va, data)
            # Track writable data/bss sections for global JNI handle watchpoint
            if sec.Characteristics & 0x80000000:  # IMAGE_SCN_MEM_WRITE
                s_end = va + max(sec.Misc_VirtualSize, len(data))
                self.data_ranges.append((va, s_end))

        if hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                name = sym.name.decode("utf-8", "replace") if sym.name else f"ord_{sym.ordinal}"
                self.exports[name] = self.img_base + sym.address

        self.mu.mem_map(self.HANDLE_POOL_BASE, self.HANDLE_POOL_SIZE)
        self.mu.mem_map(self.STACK_BASE, self.STACK_SIZE)
        self.mu.mem_map(self.HEAP_BASE, self.HEAP_SIZE)
        self.mu.mem_map(self.STUB_BASE, self.STUB_SIZE)
        self.mu.mem_map(self.TEB_BASE, self.TEB_SIZE)

        # Populate minimal fake Win64 TEB/PEB + ThreadLocalStoragePointer (gs:[0x58])
        # so any MSVC/Clang DLL with C++ static/thread_local guards runs cleanly offline!
        tls_ptr_array = self.TEB_BASE + 0x1000
        tls_block_0 = self.TEB_BASE + 0x4000
        # Copy PE .tls raw template into tls_block_0 if present
        for sec in self.pe.sections:
            if sec.Name.rstrip(b"\x00") == b".tls":
                tdata = sec.get_data()
                if tdata:
                    self.mu.mem_write(tls_block_0, tdata[:0x8000])
                break
        for slot_i in range(64):
            self.mu.mem_write(tls_ptr_array + slot_i * 8, struct.pack("<Q", tls_block_0))
        self.mu.mem_write(self.TEB_BASE + 0x08, struct.pack("<Q", self.STACK_BASE + self.STACK_SIZE))
        self.mu.mem_write(self.TEB_BASE + 0x10, struct.pack("<Q", self.STACK_BASE))
        self.mu.mem_write(self.TEB_BASE + 0x30, struct.pack("<Q", self.TEB_BASE))          # NtCurrentTeb()
        self.mu.mem_write(self.TEB_BASE + 0x58, struct.pack("<Q", tls_ptr_array))          # ThreadLocalStoragePointer
        self.mu.mem_write(self.TEB_BASE + 0x60, struct.pack("<Q", self.TEB_BASE + 0x2000)) # PEB
        self.mu.mem_write(self.TEB_BASE + 0x2010, struct.pack("<Q", self.img_base))        # PEB.ImageBaseAddress
        self.mu.reg_write(UC_X86_REG_GS_BASE, self.TEB_BASE)
        # Map KUSER_SHARED_DATA (0x7FFE0000) so Windows tick/system-time reads never fault
        self.mu.mem_map(0x7FFE0000, 0x10000)
        # Sentinel RET instruction (`ret` = 0xC3) at SENTINEL_RET
        self.mu.mem_write(self.SENTINEL_RET, b"\xc3")

    def alloc(self, size: int, align: int = 16) -> int:
        size = max(size, 1)
        addr = align_up(self.heap_ptr, align)
        if addr + size > self.HEAP_BASE + self.HEAP_SIZE:
            raise MemoryError("Mock JVM heap exhausted")
        self.heap_ptr = addr + size
        return addr

    def alloc_cstr(self, s: str) -> int:
        b = s.encode("utf-8", "replace") + b"\x00"
        p = self.alloc(len(b))
        self.mu.mem_write(p, b)
        return p

    def read_cstr(self, addr: int, max_len: int = 4096) -> str:
        if addr == 0:
            return ""
        chunks = bytearray()
        cur = addr
        while len(chunks) < max_len:
            try:
                blk = bytes(self.mu.mem_read(cur, min(64, max_len - len(chunks))))
            except UcError:
                break
            nul = blk.find(0)
            if nul >= 0:
                chunks.extend(blk[:nul])
                break
            chunks.extend(blk)
            cur += len(blk)
        return chunks.decode("utf-8", "replace")

    def _register_stub(self, fn: Callable[[], None]) -> int:
        addr = self.stub_ptr
        self.stub_ptr += 16
        self.mu.mem_write(addr, b"\xc3")  # single RET; hook runs before RET pops caller RIP
        self.stub_handlers[addr] = fn
        return addr

    # ------------------------------------------------------------------
    # Fake JNIEnv* & JavaVM* vtables
    # ------------------------------------------------------------------
    def _init_jni_tables(self) -> None:
        # Layout in STUB_BASE (HotSpot-faithful JavaThread prefix before JNIEnv*):
        #   +0x0000: JavaVM* ptr -> points to +0x0010 (JNIInvokeInterface_*)
        #   +0x0010: JNIInvokeInterface_ vtable (8 * 8 bytes)
        #   +0x2000..+0x4000: Fake HotSpot JavaThread fields (`_pending_exception` oop at jnienv_ptr - 0x100)
        #   +0x4000: JNIEnv* ptr -> points to +0x4200 (JNINativeInterface_*)
        #   +0x4200: JNINativeInterface_ vtable (233 * 8 bytes = 0x748 bytes)
        self.javavm_ptr = self.STUB_BASE + 0x0000
        javavm_vtable = self.STUB_BASE + 0x0010
        self.jnienv_ptr = self.STUB_BASE + 0x4000
        self.pending_exc_slot = self.jnienv_ptr - 0x100
        jnienv_vtable = self.STUB_BASE + 0x4200

        self.mu.mem_write(self.javavm_ptr, struct.pack("<Q", javavm_vtable))
        self.mu.mem_write(self.jnienv_ptr, struct.pack("<Q", jnienv_vtable))

        for i, name in enumerate(JAVA_VM_SLOTS):
            stub = self._register_stub(lambda n=name: self._dispatch_javavm(n))
            self.mu.mem_write(javavm_vtable + i * 8, struct.pack("<Q", stub))

        for i, name in enumerate(JNI_ENV_SLOTS):
            stub = self._register_stub(lambda idx=i, n=name: self._dispatch_jnienv(idx, n))
            self.mu.mem_write(jnienv_vtable + i * 8, struct.pack("<Q", stub))

    def _init_hotspot_vmstructs(self) -> None:
        """
        Standard OpenJDK HotSpot VMStructs exports (gHotSpotVMStructs / gHotSpotVMTypes /
        gHotSpotVMIntConstants / gHotSpotVMLongConstants) so JNI libraries that introspect
        jvm.dll's public Serviceability Agent tables offline work identically to real HotSpot.
        """
        klass_off_cell = self.alloc(8)
        self.mu.mem_write(klass_off_cell, struct.pack("<I", 0x48))  # mirror_oop + 0x48 -> Klass*
        entries = [
            ("java_lang_Class", "_klass_offset", "int", 1, 0, klass_off_cell),
            ("Klass", "_layout_helper", "jint", 0, 0x08, 0),
            ("Klass", "_super_check_offset", "juint", 0, 0x14, 0),
            ("Klass", "_secondary_super_cache", "Klass*", 0, 0x18, 0),
            ("Klass", "_secondary_supers", "Array<Klass*>*", 0, 0x20, 0),
            ("Klass", "_primary_supers", "Klass*", 0, 0x28, 0),
            ("Klass", "_super", "Klass*", 0, 0x70, 0),
        ]
        vm_arr = self.alloc((len(entries) + 1) * 48)
        for i, (tn, fn, ts, is_st, off, addr) in enumerate(entries):
            rec = struct.pack("<QQQQQQ", self.alloc_cstr(tn), self.alloc_cstr(fn), self.alloc_cstr(ts), is_st, off, addr)
            self.mu.mem_write(vm_arr + i * 48, rec)
        empty_arr = self.alloc(64)

        def make_qword_sym(val: int) -> int:
            p = self.alloc(8)
            self.mu.mem_write(p, struct.pack("<Q", val))
            return p

        self.vmstructs_syms = {
            "gHotSpotVMStructs": make_qword_sym(vm_arr),
            "gHotSpotVMStructEntryTypeNameOffset": make_qword_sym(0),
            "gHotSpotVMStructEntryFieldNameOffset": make_qword_sym(8),
            "gHotSpotVMStructEntryTypeStringOffset": make_qword_sym(16),
            "gHotSpotVMStructEntryIsStaticOffset": make_qword_sym(24),
            "gHotSpotVMStructEntryOffsetOffset": make_qword_sym(32),
            "gHotSpotVMStructEntryAddressOffset": make_qword_sym(40),
            "gHotSpotVMStructEntryArrayStride": make_qword_sym(48),
            "gHotSpotVMTypes": make_qword_sym(empty_arr),
            "gHotSpotVMTypeEntryTypeNameOffset": make_qword_sym(0),
            "gHotSpotVMTypeEntrySizeOffset": make_qword_sym(8),
            "gHotSpotVMTypeEntryArrayStride": make_qword_sym(16),
            "gHotSpotVMIntConstants": make_qword_sym(empty_arr),
            "gHotSpotVMIntConstantEntryNameOffset": make_qword_sym(0),
            "gHotSpotVMIntConstantEntryValueOffset": make_qword_sym(8),
            "gHotSpotVMIntConstantEntryArrayStride": make_qword_sym(16),
            "gHotSpotVMLongConstants": make_qword_sym(empty_arr),
            "gHotSpotVMLongConstantEntryNameOffset": make_qword_sym(0),
            "gHotSpotVMLongConstantEntryValueOffset": make_qword_sym(8),
            "gHotSpotVMLongConstantEntryArrayStride": make_qword_sym(16),
        }

    def _get_or_create_klass(self, name: str) -> Tuple[int, int]:
        """Return (narrow_klass_id, Klass* pointer) with compressed-klass base=0, shift=3."""
        if name in self.klass_by_name:
            return self.klass_by_name[name]
        # Allocate Klass* at 8-byte aligned address inside HANDLE_POOL so (klass_ptr >> 3) fits in uint32
        klass_ptr = self._alloc_mock_oop(0x100)
        narrow_id = klass_ptr >> 3  # base=0, shift=3 -> (narrow_id << 3) + 0 == klass_ptr!
        # Minimal HotSpot Klass header:
        #   +0x08 _layout_helper = 0x20
        #   +0x14 _super_check_offset = 0x28 (primary_supers[0] for java/lang/Object, 0x30 for subclasses)
        #   +0x18 _secondary_super_cache = 0
        #   +0x20 _secondary_supers -> empty Array<Klass*> (length=0)
        #   +0x28 _primary_supers[0] = Object Klass*, _primary_supers[1] = self
        empty_sec = self._alloc_mock_oop(0x40)
        self.mu.mem_write(klass_ptr + 0x08, struct.pack("<I", 0x20))
        self.mu.mem_write(klass_ptr + 0x20, struct.pack("<Q", empty_sec))
        self.klass_by_name[name] = (narrow_id, klass_ptr)
        if name == "java/lang/Object":
            self.mu.mem_write(klass_ptr + 0x14, struct.pack("<I", 0x28))
            self.mu.mem_write(klass_ptr + 0x28, struct.pack("<Q", klass_ptr))
        else:
            _, obj_k = self._get_or_create_klass("java/lang/Object")
            self.mu.mem_write(klass_ptr + 0x14, struct.pack("<I", 0x30))
            self.mu.mem_write(klass_ptr + 0x28, struct.pack("<QQ", obj_k, klass_ptr))
            self.mu.mem_write(klass_ptr + 0x70, struct.pack("<Q", obj_k))
        return narrow_id, klass_ptr

    # ------------------------------------------------------------------
    # Minimal Win32 / CRT IAT stubs
    # ------------------------------------------------------------------
    def _init_imports(self) -> None:
        if not hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            return
        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("latin1", "replace").lower()
            for imp in entry.imports:
                if not imp.address:
                    continue
                fname = imp.name.decode("latin1", "replace") if imp.name else f"ord_{imp.ordinal}"
                stub = self._register_stub(lambda d=dll_name, f=fname: self._dispatch_win32(d, f))
                self.mu.mem_write(imp.address, struct.pack("<Q", stub))

    def _install_hooks(self) -> None:
        def on_code(uc: Uc, address: int, size: int, user_data: Any) -> None:
            if address == self.SENTINEL_RET:
                uc.emu_stop()
                return
            fn = self.stub_handlers.get(address)
            if fn is not None:
                fn()

        def on_mem_write(uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> None:
            if size == 8 and value in self.watched_handles:
                obj = self.objects.get(value)
                if obj is not None:
                    self.global_handles[address] = {
                        "addr": hex(address),
                        "rva": hex(address - self.img_base),
                        "kind": obj.kind,
                        "cls": obj.cls,
                        "detail": obj.detail,
                    }

        def on_unmapped(uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> bool:
            # Auto-map zero page for benign TEB/TLS or unmapped scratch reads/writes within safe bounds
            page = address & ~0xFFF
            if page == 0 or page < 0x10000:
                return False
            try:
                uc.mem_map(page, 0x10000)
                return True
            except UcError:
                return False

        def on_intr(uc: Uc, intno: int, user_data: Any) -> None:
            # Never permit raw syscalls/interrupts — stop emulation cleanly
            uc.emu_stop()

        # SECURITY: Enforce strict offline-only sandbox — never executes target code on host OS.
        self.mu.hook_add(UC_HOOK_INTR, on_intr)
        self.mu.hook_add(UC_HOOK_CODE, on_code, begin=self.STUB_BASE, end=self.STUB_BASE + self.STUB_SIZE)
        for s_start, s_end in self.data_ranges:
            self.mu.hook_add(UC_HOOK_MEM_WRITE, on_mem_write, begin=s_start, end=s_end)
        self.mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, on_unmapped)

    # ------------------------------------------------------------------
    # Calling convention helpers (Win64 fastcall)
    # ------------------------------------------------------------------
    def arg_int(self, idx: int) -> int:
        if idx == 0: return self.mu.reg_read(UC_X86_REG_RCX)
        if idx == 1: return self.mu.reg_read(UC_X86_REG_RDX)
        if idx == 2: return self.mu.reg_read(UC_X86_REG_R8)
        if idx == 3: return self.mu.reg_read(UC_X86_REG_R9)
        rsp = self.mu.reg_read(UC_X86_REG_RSP)
        return struct.unpack("<Q", self.mu.mem_read(rsp + 8 + idx * 8, 8))[0]

    def arg_f64(self, idx: int) -> float:
        if idx < 4:
            reg = (UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3)[idx]
            val = self.mu.reg_read(reg) & 0xFFFFFFFFFFFFFFFF
            return struct.unpack("<d", struct.pack("<Q", val))[0]
        return struct.unpack("<d", struct.pack("<Q", self.arg_int(idx)))[0]

    def set_ret(self, val: int) -> None:
        self.mu.reg_write(UC_X86_REG_RAX, val & 0xFFFFFFFFFFFFFFFF)

    def set_ret_f64(self, val: float) -> None:
        bits = struct.unpack("<Q", struct.pack("<d", val))[0]
        self.mu.reg_write(UC_X86_REG_XMM0, bits)

    # ------------------------------------------------------------------
    # Mock object factories
    # ------------------------------------------------------------------
    def _alloc_mock_oop(self, size: int = 0x400) -> int:
        size = align_up(max(size, 0x400), 0x100)
        oop = self.next_oop
        self.next_oop += size
        if self.next_oop >= self.HANDLE_POOL_BASE + self.HANDLE_POOL_SIZE:
            self.next_oop = self.MOCK_OOP_BASE + 0x100
            oop = self.next_oop
            self.next_oop += size
        return oop

    def _oop_of(self, handle: int) -> int:
        if not handle or not (self.HANDLE_POOL_BASE <= handle < self.MOCK_OOP_BASE):
            return 0
        try:
            return struct.unpack("<Q", self.mu.mem_read(handle & ~3, 8))[0]
        except UcError:
            return 0

    def get_or_create_class(self, name: str) -> int:
        name = name.strip()
        if name.startswith("L") and name.endswith(";") and not name.startswith("["):
            name = name[1:-1]
        if name in self.cls_by_name:
            return self.cls_by_name[name]
        h = self.next_cls
        self.next_cls += 0x40
        oop = self._alloc_mock_oop()
        cls_nk, _ = self._get_or_create_klass("java/lang/Class")
        _, target_klass = self._get_or_create_klass(name)
        self.mu.mem_write(oop, struct.pack("<QI", 1, cls_nk))
        self.mu.mem_write(oop + 0x48, struct.pack("<Q", target_klass))  # java_lang_Class._klass_offset = 0x48
        self.mu.mem_write(h, struct.pack("<Q", oop))
        obj = MockJavaObject(h, "class", name, name)
        self.objects[h] = obj
        self.cls_by_name[name] = h
        self.watched_handles.add(h)
        self.find_classes.add(name)
        return h

    def get_or_create_mid(self, cls: str, name: str, desc: str, is_static: bool) -> int:
        key = (cls, name, desc, is_static)
        if key in self.mid_by_key:
            return self.mid_by_key[key]
        h = self.next_mid
        self.next_mid += 0x40
        oop = self._alloc_mock_oop()
        self.mu.mem_write(h, struct.pack("<Q", oop))
        obj = MockJavaObject(h, "method", cls, {"cls": cls, "name": name, "desc": desc, "static": is_static})
        self.objects[h] = obj
        self.mid_by_key[key] = h
        self.watched_handles.add(h)
        return h

    def get_or_create_fid(self, cls: str, name: str, desc: str, is_static: bool) -> int:
        key = (cls, name, desc, is_static)
        if key in self.fid_by_key:
            return self.fid_by_key[key]
        if not is_static:
            # HotSpot standard instance jfieldID encoding: (field_offset << 2) | 2
            off = self.next_inst_off
            self.next_inst_off = 0x10 + ((self.next_inst_off - 0x10 + 8) % 0x300)
            h = (off << 2) | 2
            obj = MockJavaObject(h, "field", cls, {"cls": cls, "name": name, "desc": desc, "static": False, "offset": off})
            self.objects[h] = obj
            self.fid_by_key[key] = h
            self.watched_handles.add(h)
            return h
        # HotSpot standard static jfieldID: pointer to JNIid with offset at +0x10
        h = self.next_fid
        self.next_fid += 0x40
        off = self.next_stat_off
        self.next_stat_off = 0x40 + ((self.next_stat_off - 0x40 + 8) % 0x300)
        self.mu.mem_write(h, struct.pack("<QQQQ", self._alloc_mock_oop(), off, off, off))
        obj = MockJavaObject(h, "field", cls, {"cls": cls, "name": name, "desc": desc, "static": True, "offset": off})
        self.objects[h] = obj
        self.fid_by_key[key] = h
        self.watched_handles.add(h)
        # Pre-seed standard JDK static constants into the class mirror oop
        jdk_static_consts = {
            ("java/lang/Integer", "MAX_VALUE"): 0x7FFFFFFF,
            ("java/lang/Integer", "MIN_VALUE"): -0x80000000,
            ("java/lang/Long", "MAX_VALUE"): 0x7FFFFFFFFFFFFFFF,
            ("java/lang/Short", "MAX_VALUE"): 0x7FFF,
            ("java/lang/Byte", "MAX_VALUE"): 0x7F,
        }
        if (cls, name) in jdk_static_consts:
            val = jdk_static_consts[(cls, name)]
            self.static_fields[(cls, name)] = val
            cls_h = self.get_or_create_class(cls)
            mirror_oop = self._oop_of(cls_h)
            if mirror_oop:
                self.mu.mem_write(mirror_oop + off, struct.pack("<q", val))
        return h

    def create_string(self, s: str) -> int:
        h = self.next_obj
        self.next_obj += 0x40
        oop = self._alloc_mock_oop()
        self.mu.mem_write(h, struct.pack("<Q", oop))
        str_nk, _ = self._get_or_create_klass("java/lang/String")
        self.mu.mem_write(oop, struct.pack("<QI", 1, str_nk))
        # HotSpot JDK 9+ String.value backing byte[] oop stored directly inside String oop
        raw_bytes = s.encode("latin1", "replace")
        arr_h = self.create_object("Byte[]", list(raw_bytes), kind="array")
        arr_oop = self._oop_of(arr_h)
        if arr_oop and raw_bytes:
            self.mu.mem_write(arr_oop + 0x10, raw_bytes)
        obj = MockJavaObject(h, "string", "java/lang/String", s)
        obj.fields["value"] = arr_h
        obj.fields["coder"] = 0
        # Populate String.value oop slot if GetFieldID("java/lang/String", "value", ...) has been called
        for (fc, fn, fd, fs), fh in self.fid_by_key.items():
            if fc == "java/lang/String" and not fs and fn == "value":
                off = self.objects[fh].detail.get("offset", 0x10)
                self.mu.mem_write(oop + off, struct.pack("<Q", arr_oop))
        self.objects[h] = obj
        self.strings_created.append(s)
        return h

    def create_object(self, cls: str, detail: Any = None, kind: str = "object") -> int:
        h = self.next_obj
        self.next_obj += 0x40
        need = 0x400
        if kind == "array" and isinstance(detail, list):
            need = max(0x400, 0x20 + len(detail) * 8)
        oop = self._alloc_mock_oop(need)
        self.mu.mem_write(h, struct.pack("<Q", oop))
        # HotSpot 64-bit compressed-oops header: +0x00 mark(8), +0x08 narrowKlass(4), +0x0c array length(4)
        nk, _ = self._get_or_create_klass(cls)
        if kind == "array" and isinstance(detail, list):
            self.mu.mem_write(oop, struct.pack("<QII", 1, nk, len(detail)))
        else:
            self.mu.mem_write(oop, struct.pack("<QI", 1, nk))
        self.objects[h] = MockJavaObject(h, kind, cls, detail)
        return h

    def fmt_val(self, v: int, desc: str) -> str:
        if desc in ("I", "S", "B", "C"):
            iv = v & 0xFFFFFFFF
            if iv >= 0x80000000:
                iv -= 0x100000000
            return str(iv)
        if desc == "Z":
            return "true" if (v & 0xFF) != 0 else "false"
        if desc == "J":
            lv = v & 0xFFFFFFFFFFFFFFFF
            if lv >= 0x8000000000000000:
                lv -= 0x10000000000000000
            return f"{lv}L"
        if desc == "F":
            fv = struct.unpack("<f", struct.pack("<I", v & 0xFFFFFFFF))[0]
            return f"{fv!r}F"
        if desc == "D":
            dv = struct.unpack("<d", struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))[0]
            return f"{dv!r}"
        if v == 0:
            return "null"
        obj = self.objects.get(v)
        return obj.short() if obj else f"ptr({hex(v)})"

    def _read_call_args(self, mode: str, arg_start: int, desc: str) -> List[str]:
        params, _ = parse_method_desc(desc)
        out: List[str] = []
        if mode == "A":
            arr_ptr = self.arg_int(arg_start)
            for i, pt in enumerate(params):
                raw = struct.unpack("<Q", self.mu.mem_read(arr_ptr + i * 8, 8))[0] if arr_ptr else 0
                out.append(self.fmt_val(raw, pt))
        elif mode == "V":
            va_ptr = self.arg_int(arg_start)
            for i, pt in enumerate(params):
                raw = struct.unpack("<Q", self.mu.mem_read(va_ptr + i * 8, 8))[0] if va_ptr else 0
                out.append(self.fmt_val(raw, pt))
        else:
            for i, pt in enumerate(params):
                slot = arg_start + i
                if pt in ("F", "D") and slot < 4:
                    reg = (UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3)[slot]
                    raw = self.mu.reg_read(reg) & 0xFFFFFFFFFFFFFFFF
                else:
                    raw = self.arg_int(slot)
                out.append(self.fmt_val(raw, pt))
        return out

    # ------------------------------------------------------------------
    # JavaVM & JNIEnv dispatchers
    # ------------------------------------------------------------------
    def _dispatch_javavm(self, name: str) -> None:
        if name == "GetEnv":
            penv_ptr = self.arg_int(1)
            if penv_ptr:
                self.mu.mem_write(penv_ptr, struct.pack("<Q", self.jnienv_ptr))
            self.set_ret(0)  # JNI_OK
        elif name in ("AttachCurrentThread", "AttachCurrentThreadAsDaemon"):
            penv_ptr = self.arg_int(1)
            if penv_ptr:
                self.mu.mem_write(penv_ptr, struct.pack("<Q", self.jnienv_ptr))
            self.set_ret(0)
        else:
            self.set_ret(0)

    def _dispatch_jnienv(self, slot: int, name: str) -> None:
        # ---- Class / Member discovery ----
        if name == "GetVersion":
            self.set_ret(0x000A0000)  # JNI_VERSION_10
        elif name == "FindClass":
            cname = self.read_cstr(self.arg_int(1))
            self.set_ret(self.get_or_create_class(cname))
        elif name == "GetObjectClass":
            obj = self.objects.get(self.arg_int(1))
            cname = obj.cls if obj else "java/lang/Object"
            self.set_ret(self.get_or_create_class(cname))
        elif name == "GetSuperclass":
            self.set_ret(self.get_or_create_class("java/lang/Object"))
        elif name == "IsSameObject":
            a, b = self.arg_int(1), self.arg_int(2)
            self.set_ret(1 if a == b else 0)
        elif name == "IsInstanceOf":
            obj = self.objects.get(self.arg_int(1))
            cls = self.objects.get(self.arg_int(2))
            if obj is None or cls is None:
                self.set_ret(0)
            else:
                self.set_ret(1 if (obj.cls == cls.cls or cls.cls == "java/lang/Object") else 0)
        elif name == "IsAssignableFrom":
            sub_c = self.objects.get(self.arg_int(1))
            sup_c = self.objects.get(self.arg_int(2))
            if sub_c is None or sup_c is None:
                self.set_ret(0)
            else:
                self.set_ret(1 if (sub_c.cls == sup_c.cls or sup_c.cls == "java/lang/Object") else 0)
        elif name in ("NewGlobalRef", "NewLocalRef", "NewWeakGlobalRef"):
            self.set_ret(self.arg_int(1))
        elif name == "ExceptionClear":
            self.pending_exception = 0
            self.mu.mem_write(self.pending_exc_slot, struct.pack("<Q", 0))
            self.set_ret(0)
        elif name in ("DeleteGlobalRef", "DeleteLocalRef", "DeleteWeakGlobalRef",
                      "ExceptionDescribe", "MonitorEnter", "MonitorExit"):
            self.set_ret(0)
        elif name in ("PushLocalFrame", "EnsureLocalCapacity"):
            self.set_ret(0)
        elif name == "PopLocalFrame":
            self.set_ret(self.arg_int(1))
        elif name == "ExceptionOccurred":
            self.set_ret(self.pending_exception)
        elif name == "ExceptionCheck":
            self.set_ret(1 if self.pending_exception else 0)
        elif name == "GetJavaVM":
            pvm = self.arg_int(1)
            if pvm:
                self.mu.mem_write(pvm, struct.pack("<Q", self.javavm_ptr))
            self.set_ret(0)
        elif name == "DefineClass":
            cname = self.read_cstr(self.arg_int(1))
            buf_ptr = self.arg_int(3)
            buf_len = self.arg_int(4) & 0xFFFFFFFF
            cls_bytes = bytes(self.mu.mem_read(buf_ptr, buf_len)) if buf_ptr and 0 < buf_len < 10_000_000 else b""
            rec = {"name": cname, "size": len(cls_bytes)}
            if self.dump_dir and cls_bytes:
                os.makedirs(self.dump_dir, exist_ok=True)
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", cname or f"defined_{len(self.defined_classes)}")
                out_p = os.path.join(self.dump_dir, safe + ".class")
                open(out_p, "wb").write(cls_bytes)
                rec["dumped_to"] = out_p
            self.defined_classes.append(rec)
            if self.trace_enabled:
                self.trace_events.append(f"DefineClass({cname!r}, len={len(cls_bytes)})")
            self.set_ret(self.get_or_create_class(cname or "DefinedClass"))
        elif name in ("GetMethodID", "GetStaticMethodID"):
            cls_obj = self.objects.get(self.arg_int(1))
            cname = cls_obj.cls if cls_obj else f"cls_{hex(self.arg_int(1))}"
            mname = self.read_cstr(self.arg_int(2))
            mdesc = self.read_cstr(self.arg_int(3))
            self.set_ret(self.get_or_create_mid(cname, mname, mdesc, name == "GetStaticMethodID"))
        elif name in ("GetFieldID", "GetStaticFieldID"):
            cls_obj = self.objects.get(self.arg_int(1))
            cname = cls_obj.cls if cls_obj else f"cls_{hex(self.arg_int(1))}"
            fname = self.read_cstr(self.arg_int(2))
            fdesc = self.read_cstr(self.arg_int(3))
            self.set_ret(self.get_or_create_fid(cname, fname, fdesc, name == "GetStaticFieldID"))
        elif name == "RegisterNatives":
            cls_obj = self.objects.get(self.arg_int(1))
            cname = cls_obj.cls if cls_obj else f"cls_{hex(self.arg_int(1))}"
            arr_ptr = self.arg_int(2)
            count = self.arg_int(3) & 0xFFFFFFFF
            if count > 4096:
                count = 4096
            for i in range(count):
                n_ptr, s_ptr, fn_ptr = struct.unpack("<QQQ", self.mu.mem_read(arr_ptr + i * 24, 24))
                mname = self.read_cstr(n_ptr)
                mdesc = self.read_cstr(s_ptr)
                rva = fn_ptr - self.img_base if self.img_base <= fn_ptr < self.img_base + self.img_size else fn_ptr
                self.registered_natives.append({
                    "class": cname,
                    "name": mname,
                    "desc": mdesc,
                    "va": hex(fn_ptr),
                    "rva": hex(rva),
                })
            self.set_ret(0)
        elif name == "UnregisterNatives":
            self.set_ret(0)

        # ---- Strings ----
        elif name == "NewStringUTF":
            s = self.read_cstr(self.arg_int(1))
            h = self.create_string(s)
            self.set_ret(h)
        elif name == "NewString":
            u_ptr = self.arg_int(1)
            ulen = self.arg_int(2) & 0xFFFFFFFF
            raw = bytes(self.mu.mem_read(u_ptr, min(ulen, 65536) * 2)) if u_ptr else b""
            s = raw.decode("utf-16le", "replace")
            self.set_ret(self.create_string(s))
        elif name in ("GetStringUTFChars", "GetStringCritical"):
            obj = self.objects.get(self.arg_int(1))
            s = obj.detail if (obj and obj.kind == "string") else ""
            is_copy = self.arg_int(2)
            if is_copy:
                self.mu.mem_write(is_copy, b"\x01")
            self.set_ret(self.alloc_cstr(s))
        elif name == "GetStringUTFLength":
            obj = self.objects.get(self.arg_int(1))
            s = obj.detail if (obj and obj.kind == "string") else ""
            self.set_ret(len(s.encode("utf-8", "replace")))
        elif name == "GetStringLength":
            obj = self.objects.get(self.arg_int(1))
            s = obj.detail if (obj and obj.kind == "string") else ""
            self.set_ret(len(s))
        elif name == "GetStringChars":
            obj = self.objects.get(self.arg_int(1))
            s = obj.detail if (obj and obj.kind == "string") else ""
            raw = s.encode("utf-16le") + b"\x00\x00"
            p = self.alloc(len(raw))
            self.mu.mem_write(p, raw)
            self.set_ret(p)
        elif name in ("ReleaseStringUTFChars", "ReleaseStringChars", "ReleaseStringCritical"):
            self.set_ret(0)

        # ---- Arrays ----
        elif name == "NewObjectArray":
            ln = self.arg_int(1) & 0xFFFFFFFF
            cls_obj = self.objects.get(self.arg_int(2))
            cname = f"[L{cls_obj.cls};" if cls_obj else "[Ljava/lang/Object;"
            init_el = self.arg_int(3)
            h = self.create_object(cname, [init_el] * min(ln, 4096), kind="array")
            if self.trace_enabled:
                self.trace_events.append(f"v{h & 0xFFF:x} = new {cname}[{ln}]")
            self.set_ret(h)
        elif name.startswith("New") and name.endswith("Array"):
            ln = self.arg_int(1) & 0xFFFFFFFF
            prim = name[3:-5]
            h = self.create_object(f"{prim}[]", [0] * min(ln, 65536), kind="array")
            self.set_ret(h)
        elif name == "GetArrayLength":
            obj = self.objects.get(self.arg_int(1))
            self.set_ret(len(obj.detail) if (obj and obj.kind == "array") else 0)
        elif name == "GetObjectArrayElement":
            obj = self.objects.get(self.arg_int(1))
            idx = self.arg_int(2) & 0xFFFFFFFF
            val = obj.detail[idx] if (obj and obj.kind == "array" and idx < len(obj.detail)) else 0
            self.set_ret(val)
        elif name == "SetObjectArrayElement":
            arr_h = self.arg_int(1)
            idx = self.arg_int(2) & 0xFFFFFFFF
            val_h = self.arg_int(3)
            obj = self.objects.get(arr_h)
            if obj and obj.kind == "array" and idx < len(obj.detail):
                obj.detail[idx] = val_h
            if self.trace_enabled:
                self.trace_events.append(f"v{arr_h & 0xFFF:x}[{idx}] = {self.fmt_val(val_h, 'Ljava/lang/Object;')}")
            self.set_ret(0)
        elif name.startswith("Set") and name.endswith("ArrayRegion"):
            arr_h = self.arg_int(1)
            start = self.arg_int(2) & 0xFFFFFFFF
            ln = self.arg_int(3) & 0xFFFFFFFF
            buf_ptr = self.arg_int(4)
            obj = self.objects.get(arr_h)
            elem_sz = {"Boolean": 1, "Byte": 1, "Char": 2, "Short": 2, "Int": 4, "Float": 4, "Long": 8, "Double": 8}.get(name[3:-11], 1)
            if obj and obj.kind == "array" and buf_ptr:
                n_copy = min(ln, max(0, len(obj.detail) - start))
                raw = bytes(self.mu.mem_read(buf_ptr, min(ln, 65536) * elem_sz))
                fmt = {1: "B", 2: "H", 4: "I", 8: "Q"}[elem_sz]
                for i in range(n_copy):
                    obj.detail[start + i] = struct.unpack_from("<" + fmt, raw, i * elem_sz)[0]
                # Mirror raw array elements directly into HotSpot array oop payload at +0x10!
                oop = self._oop_of(arr_h)
                if oop and n_copy > 0:
                    self.mu.mem_write(oop + 0x10 + start * elem_sz, raw[:n_copy * elem_sz])
            self.set_ret(0)
        elif name.startswith("Get") and name.endswith("ArrayRegion"):
            arr_h = self.arg_int(1)
            start = self.arg_int(2) & 0xFFFFFFFF
            ln = self.arg_int(3) & 0xFFFFFFFF
            buf_ptr = self.arg_int(4)
            obj = self.objects.get(arr_h)
            elem_sz = {"Boolean": 1, "Byte": 1, "Char": 2, "Short": 2, "Int": 4, "Float": 4, "Long": 8, "Double": 8}.get(name[3:-11], 1)
            if obj and obj.kind == "array" and buf_ptr:
                n_copy = min(ln, max(0, len(obj.detail) - start))
                oop = self._oop_of(arr_h)
                if oop and n_copy > 0:
                    # Read directly from HotSpot array oop payload at +0x10 so direct oop mutations are visible!
                    raw = bytes(self.mu.mem_read(oop + 0x10 + start * elem_sz, n_copy * elem_sz))
                    self.mu.mem_write(buf_ptr, raw)
                else:
                    fmt = {1: "B", 2: "H", 4: "I", 8: "Q"}[elem_sz]
                    out = bytearray()
                    for i in range(n_copy):
                        out.extend(struct.pack("<" + fmt, obj.detail[start + i]))
                    self.mu.mem_write(buf_ptr, bytes(out))
            self.set_ret(0)
        elif (name.startswith("Get") and name.endswith("ArrayElements")) or name == "GetPrimitiveArrayCritical":
            arr_h = self.arg_int(1)
            obj = self.objects.get(arr_h)
            n = len(obj.detail) if (obj and obj.kind == "array") else 16
            p = self.alloc(max(n * 8, 64))
            self.set_ret(p)
        elif (name.startswith("Release") and name.endswith("ArrayElements")) or name == "ReleasePrimitiveArrayCritical":
            self.set_ret(0)

        # ---- Object creation ----
        elif name == "AllocObject":
            cls_obj = self.objects.get(self.arg_int(1))
            cname = cls_obj.cls if cls_obj else "java/lang/Object"
            self.set_ret(self.create_object(cname))
        elif name in ("NewObject", "NewObjectV", "NewObjectA"):
            cls_obj = self.objects.get(self.arg_int(1))
            mid_obj = self.objects.get(self.arg_int(2))
            cname = cls_obj.cls if cls_obj else (mid_obj.cls if mid_obj else "java/lang/Object")
            desc = mid_obj.detail["desc"] if (mid_obj and mid_obj.kind == "method") else "()V"
            mode = name[-1] if name[-1] in ("V", "A") else ""
            args = self._read_call_args(mode, 3, desc)
            h = self.create_object(cname)
            # If this is a 1-arg box/atomic/buffer constructor (e.g. AtomicInteger(I), StringBuilder(I)),
            # populate `value` in both mock fields and HotSpot oop memory so direct oop probes match Get*Field!
            params, _ = parse_method_desc(desc)
            if len(params) == 1 and params[0] in ("I", "J", "Z", "B", "S", "C", "F", "D"):
                if mode in ("A", "V"):
                    p = self.arg_int(3)
                    raw0 = struct.unpack("<Q", self.mu.mem_read(p, 8))[0] if p else 0
                else:
                    raw0 = self.arg_int(3)
                obj = self.objects[h]
                oop = self._oop_of(h)
                if cname in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
                    cap = max(16, min(int(raw0 & 0xFFFFFFFF), 4096))
                    arr_h = self.create_object("Byte[]", [0] * cap, kind="array")
                    arr_oop = self._oop_of(arr_h)
                    obj.fields["value"] = arr_h
                    obj.fields["count"] = 0
                    obj.fields["coder"] = 0
                    if oop:
                        for (fc, fn, fd, fs), fh in self.fid_by_key.items():
                            if fc in (cname, "java/lang/AbstractStringBuilder") and not fs:
                                off = self.objects[fh].detail.get("offset", 0x10)
                                if fn == "value":
                                    self.mu.mem_write(oop + off, struct.pack("<Q", arr_oop))
                                elif fn in ("count", "coder"):
                                    self.mu.mem_write(oop + off, struct.pack("<I", 0))
                else:
                    obj.fields["value"] = raw0
                    if oop:
                        for (fc, fn, fd, fs), fh in self.fid_by_key.items():
                            if fc == cname and not fs and fn == "value":
                                off = self.objects[fh].detail.get("offset", 0x10)
                                self.mu.mem_write(oop + off, struct.pack("<Q", raw0 & 0xFFFFFFFFFFFFFFFF))
            if self.trace_enabled:
                self.trace_events.append(f"v{h & 0xFFF:x} = new {cname}({', '.join(args)})")
            self.set_ret(h)

        # ---- Field access ----
        elif name.startswith("GetStatic") and name.endswith("Field"):
            cls_obj = self.objects.get(self.arg_int(1))
            fid_obj = self.objects.get(self.arg_int(2))
            cname = fid_obj.detail["cls"] if fid_obj else (cls_obj.cls if cls_obj else "?")
            fname = fid_obj.detail["name"] if fid_obj else "?"
            fdesc = fid_obj.detail["desc"] if fid_obj else "Ljava/lang/Object;"
            val = self.static_fields.get((cname, fname))
            if val is None:
                if name == "GetStaticObjectField":
                    cls_t = fdesc[1:-1] if fdesc.startswith("L") and fdesc.endswith(";") else fdesc
                    val = self.create_object(cls_t, detail=f"{cname}.{fname}", kind="symbolic")
                else:
                    val = 0
            if self.trace_enabled:
                self.trace_events.append(f"GETSTATIC {cname}.{fname}:{fdesc} -> {self.fmt_val(val, fdesc)}")
            if name in ("GetStaticFloatField", "GetStaticDoubleField"):
                self.set_ret_f64(0.0)
            else:
                self.set_ret(val)
        elif name.startswith("SetStatic") and name.endswith("Field"):
            cls_h = self.arg_int(1)
            fid_obj = self.objects.get(self.arg_int(2))
            cname = fid_obj.detail["cls"] if fid_obj else "?"
            fname = fid_obj.detail["name"] if fid_obj else "?"
            fdesc = fid_obj.detail["desc"] if fid_obj else "Ljava/lang/Object;"
            val = self.arg_int(3)
            self.static_fields[(cname, fname)] = val
            mirror_oop = self._oop_of(cls_h)
            if mirror_oop and fid_obj and "offset" in fid_obj.detail:
                self.mu.mem_write(mirror_oop + fid_obj.detail["offset"], struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))
            if self.trace_enabled:
                self.trace_events.append(f"PUTSTATIC {cname}.{fname} = {self.fmt_val(val, fdesc)}")
            self.set_ret(0)
        elif name.startswith("Get") and name.endswith("Field"):
            obj_h = self.arg_int(1)
            obj = self.objects.get(obj_h)
            fid_obj = self.objects.get(self.arg_int(2))
            fname = fid_obj.detail["name"] if fid_obj else "?"
            fdesc = fid_obj.detail["desc"] if fid_obj else "Ljava/lang/Object;"
            val = obj.fields.get(fname) if obj else None
            if val is None:
                if name == "GetObjectField":
                    cls_t = fdesc[1:-1] if fdesc.startswith("L") and fdesc.endswith(";") else fdesc
                    val = self.create_object(cls_t, detail=f"{obj.short() if obj else 'obj'}.{fname}", kind="symbolic")
                else:
                    val = 0
            if self.trace_enabled:
                self.trace_events.append(f"GETFIELD {obj.short() if obj else hex(obj_h)}.{fname} -> {self.fmt_val(val, fdesc)}")
            if name in ("GetFloatField", "GetDoubleField"):
                self.set_ret_f64(0.0)
            else:
                self.set_ret(val)
        elif name.startswith("Set") and name.endswith("Field"):
            obj_h = self.arg_int(1)
            obj = self.objects.get(obj_h)
            fid_obj = self.objects.get(self.arg_int(2))
            fname = fid_obj.detail["name"] if fid_obj else "?"
            fdesc = fid_obj.detail["desc"] if fid_obj else "Ljava/lang/Object;"
            val = self.arg_int(3)
            if obj is not None:
                obj.fields[fname] = val
            oop = self._oop_of(obj_h)
            if oop and fid_obj and "offset" in fid_obj.detail:
                self.mu.mem_write(oop + fid_obj.detail["offset"], struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))
            if self.trace_enabled:
                self.trace_events.append(f"PUTFIELD {obj.short() if obj else hex(obj_h)}.{fname} = {self.fmt_val(val, fdesc)}")
            self.set_ret(0)

        # ---- Method invocations ----
        elif name.startswith("Call"):
            is_static = name.startswith("CallStatic")
            is_nonvirt = name.startswith("CallNonvirtual")
            mode = name[-1] if name[-1] in ("V", "A") else ""
            if is_nonvirt:
                recv_h, mid_h, arg_start = self.arg_int(1), self.arg_int(3), 4
            else:
                recv_h, mid_h, arg_start = self.arg_int(1), self.arg_int(2), 3
            recv_obj = self.objects.get(recv_h)
            mid_obj = self.objects.get(mid_h)
            mcls = mid_obj.detail["cls"] if mid_obj else (recv_obj.cls if recv_obj else "?")
            mname = mid_obj.detail["name"] if mid_obj else "?"
            mdesc = mid_obj.detail["desc"] if mid_obj else "()V"
            args = self._read_call_args(mode, arg_start, mdesc)
            _, ret_t = parse_method_desc(mdesc)
            ret_val = 0
            if "ObjectMethod" in name:
                rcls = ret_t[1:-1] if ret_t.startswith("L") and ret_t.endswith(";") else ret_t
                ret_val = self.create_object(rcls, detail=f"ret<{mcls}.{mname}>", kind="symbolic")
                self.set_ret(ret_val)
            elif "FloatMethod" in name or "DoubleMethod" in name:
                self.set_ret_f64(0.0)
            else:
                self.set_ret(0)
            if self.trace_enabled:
                pfx = f"{mcls}." if is_static else f"{recv_obj.short() if recv_obj else hex(recv_h)}."
                ret_s = f"v{ret_val & 0xFFF:x} = " if ret_val else ""
                self.trace_events.append(f"{ret_s}{pfx}{mname}({', '.join(args)})  // {mdesc}")

        # ---- Exceptions / Direct buffers / Misc ----
        elif name in ("Throw", "ThrowNew"):
            if name == "Throw":
                exc_h = self.arg_int(1)
                msg = ""
            else:
                cls_obj = self.objects.get(self.arg_int(1))
                cname = cls_obj.cls if cls_obj else "java/lang/Throwable"
                msg = self.read_cstr(self.arg_int(2))
                exc_h = self.create_object(cname, detail=msg)
            self.pending_exception = exc_h
            exc_oop = self._oop_of(exc_h)
            self.mu.mem_write(self.pending_exc_slot, struct.pack("<Q", exc_oop))
            if self.trace_enabled:
                self.trace_events.append(f"{name}({msg!r})")
            self.set_ret(0)
        elif name == "GetDirectBufferAddress":
            buf_h = self.arg_int(1)
            obj = self.objects.get(buf_h)
            if obj and isinstance(obj.detail, tuple) and len(obj.detail) == 2 and obj.detail[0] == "direct_buf":
                self.set_ret(obj.detail[1][0])
            else:
                # Auto-provide an in-memory zero buffer (or pre-loaded direct buffer if attached)
                if getattr(self, "default_direct_buf", None):
                    self.set_ret(self.default_direct_buf[0])
                else:
                    self.set_ret(self.alloc(65536))
        elif name == "GetDirectBufferCapacity":
            buf_h = self.arg_int(1)
            obj = self.objects.get(buf_h)
            if obj and isinstance(obj.detail, tuple) and len(obj.detail) == 2 and obj.detail[0] == "direct_buf":
                self.set_ret(obj.detail[1][1])
            elif getattr(self, "default_direct_buf", None):
                self.set_ret(self.default_direct_buf[1])
            else:
                self.set_ret(65536)
        else:
            self.set_ret(0)

    # ------------------------------------------------------------------
    # Minimal Win32 / CRT stubs
    # ------------------------------------------------------------------
    def _dispatch_win32(self, dll: str, fname: str) -> None:
        if fname in ("malloc", "calloc"):
            sz = self.arg_int(0) * self.arg_int(1) if fname == "calloc" else self.arg_int(0)
            self.set_ret(self.alloc(min(sz, 4 * 1024 * 1024)))
        elif fname == "realloc":
            old_p, sz = self.arg_int(0), self.arg_int(1)
            new_p = self.alloc(min(sz, 4 * 1024 * 1024))
            if old_p:
                try:
                    self.mu.mem_write(new_p, bytes(self.mu.mem_read(old_p, min(sz, 65536))))
                except UcError:
                    pass
            self.set_ret(new_p)
        elif fname in ("free", "HeapFree", "VirtualFree", "DeleteCriticalSection",
                       "EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection",
                       "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx",
                       "InitializeSListHead", "AcquireSRWLockExclusive", "ReleaseSRWLockExclusive",
                       "AcquireSRWLockShared", "ReleaseSRWLockShared", "CloseHandle"):
            self.set_ret(1)
        elif fname == "HeapAlloc":
            self.set_ret(self.alloc(min(self.arg_int(2), 4 * 1024 * 1024)))
        elif fname == "GetProcessHeap":
            self.set_ret(0x7E00_8000)
        elif fname == "VirtualAlloc":
            sz = self.arg_int(1) or 0x1000
            self.set_ret(self.alloc(min(sz, 8 * 1024 * 1024), align=0x1000))
        elif fname == "VirtualProtect":
            old_p = self.arg_int(3)
            if old_p:
                self.mu.mem_write(old_p, struct.pack("<I", 0x40))
            self.set_ret(1)
        elif fname in ("memcpy", "memmove"):
            dst, src, n = self.arg_int(0), self.arg_int(1), self.arg_int(2)
            if dst and src and 0 < n < 16 * 1024 * 1024:
                self.mu.mem_write(dst, bytes(self.mu.mem_read(src, n)))
            self.set_ret(dst)
        elif fname == "memset":
            dst, val, n = self.arg_int(0), self.arg_int(1) & 0xFF, self.arg_int(2)
            if dst and 0 < n < 16 * 1024 * 1024:
                self.mu.mem_write(dst, bytes([val]) * n)
            self.set_ret(dst)
        elif fname == "strlen":
            self.set_ret(len(self.read_cstr(self.arg_int(0)).encode("utf-8")))
        elif fname == "strcmp":
            a, b = self.read_cstr(self.arg_int(0)), self.read_cstr(self.arg_int(1))
            self.set_ret(0 if a == b else (0xFFFFFFFFFFFFFFFF if a < b else 1))
        elif fname == "strncmp":
            n = self.arg_int(2)
            a, b = self.read_cstr(self.arg_int(0), n)[:n], self.read_cstr(self.arg_int(1), n)[:n]
            self.set_ret(0 if a == b else (0xFFFFFFFFFFFFFFFF if a < b else 1))
        elif fname == "TlsAlloc":
            s = self.next_tls; self.next_tls += 1
            self.tls_slots[s] = 0
            self.set_ret(s)
        elif fname == "TlsGetValue":
            self.set_ret(self.tls_slots.get(self.arg_int(0), 0))
        elif fname == "TlsSetValue":
            self.tls_slots[self.arg_int(0)] = self.arg_int(1)
            self.set_ret(1)
        elif fname == "GetCurrentThreadId":
            self.set_ret(0x1337)
        elif fname == "GetCurrentProcessId":
            self.set_ret(0x4242)
        elif fname == "GetCurrentProcess":
            self.set_ret(0xFFFFFFFFFFFFFFFF)
        elif fname in ("QueryPerformanceCounter", "GetSystemTimeAsFileTime"):
            p = self.arg_int(0)
            if p:
                self.mu.mem_write(p, struct.pack("<Q", 133800000000000000))
            self.set_ret(1)
        elif fname == "GetTickCount64":
            self.set_ret(100000)
        elif fname in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent"):
            if fname == "CheckRemoteDebuggerPresent":
                pb = self.arg_int(1)
                if pb:
                    self.mu.mem_write(pb, struct.pack("<I", 0))
            self.set_ret(0 if fname == "IsDebuggerPresent" else 1)
        elif fname == "IsProcessorFeaturePresent":
            self.set_ret(1)
        elif fname == "GetProcAddress":
            sym = self.read_cstr(self.arg_int(1))
            if sym in self.vmstructs_syms:
                self.set_ret(self.vmstructs_syms[sym])
            else:
                self.set_ret(self.exports.get(sym, 0))
        elif fname == "VirtualQuery":
            # Fill MEMORY_BASIC_INFORMATION (48 bytes on x64): BaseAddress, AllocationBase, AllocationProtect,
            # PartitionId/pad, RegionSize, State(MEM_COMMIT=0x1000), Protect(PAGE_EXECUTE_READ=0x20), Type(MEM_IMAGE=0x1000000)
            addr, mbi_ptr, sz = self.arg_int(0), self.arg_int(1), self.arg_int(2)
            if mbi_ptr and sz >= 48:
                base = addr & ~0xFFF
                if self.img_base <= addr < self.img_base + self.img_size:
                    alloc_base, prot, mtype = self.img_base, 0x20, 0x1000000
                elif self.STUB_BASE <= addr < self.STUB_BASE + self.STUB_SIZE:
                    # Treat fake JNIEnv/JavaVM stub region as an executable jvm.dll MEM_IMAGE
                    alloc_base, prot, mtype = self.STUB_BASE, 0x20, 0x1000000
                else:
                    alloc_base, prot, mtype = base, 0x04, 0x20000
                mbi = struct.pack("<QQIIQIIII", base, alloc_base, prot, 0, 0x10000, 0x1000, prot, mtype, 0)
                self.mu.mem_write(mbi_ptr, mbi)
                self.set_ret(48)
            else:
                self.set_ret(0)
        elif fname in ("CreateFileW", "CreateFileA"):
            # Pure in-memory mock handle (never touches host filesystem!)
            self.set_ret(0x0000_2345)
        elif fname == "GetFileSizeEx":
            p_sz = self.arg_int(1)
            if p_sz:
                self.mu.mem_write(p_sz, struct.pack("<Q", 0x10000))
            self.set_ret(1)
        elif fname == "ReadFile":
            buf_p, n_req, p_read = self.arg_int(1), self.arg_int(2) & 0xFFFFFFFF, self.arg_int(3)
            n = min(n_req, 0x10000)
            if buf_p and n:
                self.mu.mem_write(buf_p, b"\x00" * n)
            if p_read:
                self.mu.mem_write(p_read, struct.pack("<I", n))
            self.set_ret(1)
        elif fname == "GetModuleHandleW":
            name_p = self.arg_int(0)
            if name_p == 0:
                self.set_ret(self.img_base)
            else:
                # Read UTF-16LE module name; map jvm.dll to STUB_BASE so VirtualQuery/GetModuleFileName match!
                raw_w = bytes(self.mu.mem_read(name_p, 64))
                mname = raw_w.decode("utf-16le", "ignore").split("\x00", 1)[0].lower()
                self.set_ret(self.STUB_BASE if "jvm" in mname else self.img_base)
        elif fname == "GetModuleHandleA":
            name_p = self.arg_int(0)
            if name_p == 0:
                self.set_ret(self.img_base)
            else:
                mname = self.read_cstr(name_p, 64).lower()
                self.set_ret(self.STUB_BASE if "jvm" in mname else self.img_base)
        elif fname == "CreateToolhelp32Snapshot":
            self.set_ret(0x0000_1234)  # valid non-null, non-INVALID_HANDLE_VALUE snapshot
        elif fname in ("Process32FirstW", "Process32NextW", "Process32First", "Process32Next",
                       "Module32FirstW", "Module32NextW", "Module32First", "Module32Next"):
            self.set_ret(0)  # empty benign process/module list
        elif fname == "GetModuleFileNameW":
            buf_p, cap = self.arg_int(1), self.arg_int(2) & 0xFFFFFFFF
            fake = "C:\\Program Files\\Java\\bin\\javaw.exe"
            if buf_p and cap > len(fake):
                self.mu.mem_write(buf_p, (fake + "\x00").encode("utf-16le"))
                self.set_ret(len(fake))
            else:
                self.set_ret(0)
        elif fname == "GetModuleFileNameA":
            buf_p, cap = self.arg_int(1), self.arg_int(2) & 0xFFFFFFFF
            fake = b"C:\\Program Files\\Java\\bin\\javaw.exe"
            if buf_p and cap > len(fake):
                self.mu.mem_write(buf_p, fake + b"\x00")
                self.set_ret(len(fake))
            else:
                self.set_ret(0)
        elif fname == "rand_s":
            p = self.arg_int(0)
            if p:
                self.mu.mem_write(p, struct.pack("<I", 0x5A3C96E1))
            self.set_ret(0)
        elif fname in ("_initterm", "_initterm_e"):
            self.set_ret(0)
        elif fname in ("GetEnvironmentVariableA", "GetEnvironmentVariableW", "getenv"):
            self.set_ret(0)
        elif fname in ("_Init_thread_header", "_Init_thread_footer", "_Init_thread_abort"):
            # MSVC thread-safe static local initialization (`static T x = ...;`)
            p = self.arg_int(0)
            if fname == "_Init_thread_header" and p:
                self.mu.mem_write(p, struct.pack("<i", -1))
            elif fname == "_Init_thread_footer" and p:
                self.mu.mem_write(p, struct.pack("<i", 1))
            self.set_ret(0)
        elif fname == "RtlCaptureContext":
            self.set_ret(0)
        else:
            self.unhandled_imports.add(f"{dll}!{fname}")
            self.set_ret(0)

    # ------------------------------------------------------------------
    # Execution entry points
    # ------------------------------------------------------------------
    def call_va(self, va: int, args: List[int], max_insns: int = 2_000_000) -> Tuple[int, Optional[str]]:
        rsp = self.STACK_BASE + self.STACK_SIZE - 0x2000
        # Push extra stack args (5th+) above 32-byte Win64 shadow space
        for i in range(4, len(args)):
            self.mu.mem_write(rsp + 8 + i * 8, struct.pack("<Q", args[i] & 0xFFFFFFFFFFFFFFFF))
        # Return address at [rsp] = SENTINEL_RET
        self.mu.mem_write(rsp, struct.pack("<Q", self.SENTINEL_RET))
        self.mu.reg_write(UC_X86_REG_RSP, rsp)
        self.mu.reg_write(UC_X86_REG_RBX, 0)
        self.mu.reg_write(UC_X86_REG_RSI, 0)
        self.mu.reg_write(UC_X86_REG_RDI, 0)
        for reg, idx in ((UC_X86_REG_RCX, 0), (UC_X86_REG_RDX, 1), (UC_X86_REG_R8, 2), (UC_X86_REG_R9, 3)):
            self.mu.reg_write(reg, (args[idx] if idx < len(args) else 0) & 0xFFFFFFFFFFFFFFFF)
        try:
            self.mu.emu_start(va, self.SENTINEL_RET, count=max_insns)
            return self.mu.reg_read(UC_X86_REG_RAX), None
        except UcError as e:
            rip = self.mu.reg_read(UC_X86_REG_RIP)
            return 0, f"{e} @ RIP={hex(rip)} (RVA={hex(rip - self.img_base)})"

    def run_probe(self, max_init_calls: int = 512, run_dllmain: bool = True,
                  resolve_getters: bool = True, trace_sample_for_globals: int = 0,
                  string_pool: Optional[bytes] = None) -> dict:
        """
        Generic probe of ANY unpacked JNI DLL:
          1. Static .pdata + Capstone JNI wrapper-thunk & lazy-cache-getter detection
          2. Optional DllMain(hModule, DLL_PROCESS_ATTACH, NULL) to init CRT/static tables
          3. Emulate JNI_OnLoad(JavaVM*, NULL) if exported
          4. Emulate every exported Java_* loader/init function (e.g. $jnicLoader, registerNativesForClass, init)
          5. Emulate all statically detected `lazy_cache_getter` functions (e.g. JNIC cached FindClass/GetMethodID/GetFieldID getters!)
             -> automatically resolves hundreds/thousands of global jclass/jmethodID/jfieldID handles with ZERO protector assumptions!
        """
        thunks = detect_jni_thunks_in_pe(self.dll_path)
        run_log: List[dict] = []

        # 0. DllMain(DLL_PROCESS_ATTACH) if PE has an entry point
        if run_dllmain and self.pe.OPTIONAL_HEADER.AddressOfEntryPoint:
            ep = self.img_base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
            ret, err = self.call_va(ep, [self.img_base, 1, 0], max_insns=2_000_000)
            run_log.append({"export": "DllMain", "va": hex(ep), "ret": hex(ret), "err": err})

        # 1. JNI_OnLoad
        if "JNI_OnLoad" in self.exports:
            va = self.exports["JNI_OnLoad"]
            ret, err = self.call_va(va, [self.javavm_ptr, 0], max_insns=5_000_000)
            run_log.append({"export": "JNI_OnLoad", "va": hex(va), "ret": hex(ret), "err": err})

        # 2. Exported Java_* init / loader / registerNatives functions
        java_exports = sorted((n, va) for n, va in self.exports.items() if n.startswith("Java_"))
        for idx, (ename, va) in enumerate(java_exports[:max_init_calls]):
            dm = demangle_jni_export(ename)
            cls_name = dm[0] if dm else ename
            meth_name = dm[1] if dm else ""
            cls_h = self.get_or_create_class(cls_name)
            # Detect class-loader / init signatures:
            #   - (JNIEnv*, jclass)                         e.g. $jnicLoader()V
            #   - (JNIEnv*, jclass, jint)                   e.g. registerNativesForClass(I)V
            #   - (JNIEnv*, jclass, jclass, jint)           e.g. init(Class, int)V
            #   - (JNIEnv*, jclass, jint, jclass)           e.g. registerNativesForClass(int, Class)V
            if "jnicLoader" in meth_name:
                ret, err = self.call_va(va, [self.jnienv_ptr, cls_h], max_insns=1_000_000)
                run_log.append({"export": ename, "class": cls_name, "ret": hex(ret), "err": err})
            elif meth_name in ("init", "registerNativesForClass", "registerNatives"):
                # Prefer exact (class, class_id) pairs parsed statically from `<clinit>` bytecode in the companion JAR!
                matched_key = None
                for lk in self.jar_loader_ids:
                    if lk.startswith(f"{cls_name}.{meth_name}("):
                        matched_key = lk
                        break
                if matched_key is not None:
                    pairs = self.jar_loader_ids[matched_key]
                    loader_desc = matched_key[matched_key.index("("):]
                    for pidx, (target_cls, cid) in enumerate(pairs[:max_init_calls]):
                        tc_h = self.get_or_create_class(target_cls)
                        if loader_desc.startswith("(Ljava/lang/Class;I)"):
                            args = [self.jnienv_ptr, cls_h, tc_h, cid]
                        elif loader_desc.startswith("(ILjava/lang/Class;)"):
                            args = [self.jnienv_ptr, cls_h, cid, tc_h]
                        else:
                            args = [self.jnienv_ptr, cls_h, cid]
                        # First call may perform one-time ChaCha20/HotSpot runtime init; give it a generous budget
                        budget = 50_000_000 if pidx == 0 else 2_000_000
                        ret, err = self.call_va(va, args, max_insns=budget)
                        run_log.append({"export": ename, "arg_id": cid, "target": target_cls, "err": err})
                elif self.jar_natives:
                    jar_cls_list = sorted(self.jar_natives.keys())
                    loader_desc = None
                    for m in self.jar_natives.get(cls_name, []):
                        if m["name"] == meth_name:
                            loader_desc = m["desc"]
                            break
                    for cid, target_cls in enumerate(jar_cls_list[:max_init_calls]):
                        tc_h = self.get_or_create_class(target_cls)
                        if loader_desc and loader_desc.startswith("(Ljava/lang/Class;I)"):
                            args = [self.jnienv_ptr, cls_h, tc_h, cid]
                        elif loader_desc and loader_desc.startswith("(ILjava/lang/Class;)"):
                            args = [self.jnienv_ptr, cls_h, cid, tc_h]
                        else:
                            args = [self.jnienv_ptr, cls_h, cid]
                        budget = 50_000_000 if cid == 0 else 500_000
                        ret, err = self.call_va(va, args, max_insns=budget)
                        if cid < 5 or err is None:
                            run_log.append({"export": ename, "arg_id": cid, "target": target_cls, "err": err})
                else:
                    for cid in range(16):
                        ret, err = self.call_va(va, [self.jnienv_ptr, cls_h, cid], max_insns=300_000)
                        run_log.append({"export": ename, "arg_id": cid, "err": err})
            else:
                # Regular direct-exported JNI native method (no RegisterNatives needed)
                desc = dm[2] if dm and dm[2] else None
                is_st = False
                if desc is None and cls_name in self.jar_natives:
                    for jm in self.jar_natives[cls_name]:
                        if jm["name"] == meth_name:
                            desc = jm["desc"]
                            is_st = jm["static"]
                            break
                self.registered_natives.append({
                    "class": cls_name,
                    "name": meth_name,
                    "desc": desc or "()V",
                    "static": is_st,
                    "va": hex(va),
                    "rva": hex(va - self.img_base),
                    "via": "direct_export",
                })

        # 3. Emulate statically detected lazy-cached JNI getters (FindClass / Get*MethodID / Get*FieldID)
        #    Calling `getter(env)` in the sandbox triggers the one-time lookup, populates its `.bss` cache
        #    (captured automatically by our memory-write watchpoint!), and gives Layer 2 & 3 exact names!
        if resolve_getters:
            getters = [(int(va_s, 0), info) for va_s, info in thunks.items() if info.get("kind") == "lazy_cache_getter"]
            for gva, ginfo in getters:
                ret, err = self.call_va(gva, [self.jnienv_ptr], max_insns=100_000)
                if err is None and ret in self.objects:
                    obj = self.objects[ret]
                    self.resolved_getters[hex(gva)] = {
                        "va": hex(gva),
                        "rva": ginfo["rva"],
                        "jni_name": ginfo["jni_name"],
                        "kind": obj.kind,
                        "cls": obj.cls,
                        "detail": obj.detail,
                    }

        # 3b. Universal static RegisterNatives fallback (for VMProtected JNI_OnLoad binaries whose
        #     per-class registration functions live in normal .text)
        if len(self.registered_natives) == 0:
            static_regs = scan_static_registernatives(self.dll_path, jar_natives=self.jar_natives, string_pool=string_pool)
            self.registered_natives.extend(static_regs)

        # Deduplicate registered natives by (class, name, desc, va)
        seen_reg = set()
        dedup_reg = []
        for r in self.registered_natives:
            k = (r["class"], r["name"], r["desc"], r["va"])
            if k not in seen_reg:
                seen_reg.add(k)
                dedup_reg.append(r)
        self.registered_natives = dedup_reg

        # Attach static flag from JAR if known
        for r in self.registered_natives:
            for jm in self.jar_natives.get(r["class"], []):
                if jm["name"] == r["name"] and jm["desc"] == r["desc"]:
                    r["static"] = jm["static"]
                    break

        # 4. Optional trace sweep over registered natives to harvest lazy per-class global JNI caches
        if trace_sample_for_globals > 0:
            for r in self.registered_natives[:trace_sample_for_globals]:
                rva = int(r["rva"], 0)
                if 0 < rva < self.img_size:
                    self.trace_method(rva, desc=r["desc"], is_static=bool(r.get("static", False)),
                                      this_cls=r["class"], max_insns=300_000)

        return {
            "dll": self.dll_path,
            "jar": self.jar_path,
            "image_base": hex(self.img_base),
            "exports_count": len(self.exports),
            "thunks": thunks,
            "resolved_getters": self.resolved_getters,
            "registered_natives": self.registered_natives,
            "defined_classes": self.defined_classes,
            "global_handles": {hex(a): v for a, v in sorted(self.global_handles.items())},
            "classes_seen": sorted(self.find_classes),
            "strings_created_sample": self.strings_created[:100],
            "unhandled_imports": sorted(self.unhandled_imports),
            "probe_log_summary": {
                "calls": len(run_log),
                "ok": sum(1 for x in run_log if not x.get("err")),
                "errors": [x for x in run_log if x.get("err")][:10],
            },
        }

    def trace_method(self, rva: int, desc: str = "()V", is_static: bool = False,
                     this_cls: str = "Target", max_insns: int = 1_500_000) -> dict:
        """Emulate any single native method and return its Java-level JNI call trace."""
        self.trace_events = []
        self.trace_enabled = True
        recv_h = self.get_or_create_class(this_cls) if is_static else self.create_object(this_cls, detail="this", kind="symbolic")
        params, _ = parse_method_desc(desc)
        call_args = [self.jnienv_ptr, recv_h]
        for i, pt in enumerate(params):
            if pt.startswith("L") or pt.startswith("["):
                cls_t = pt[1:-1] if pt.startswith("L") and pt.endswith(";") else pt
                if pt == "[Ljava/lang/Object;":
                    # Supply a 12-slot array of symbolic/zero elements
                    call_args.append(self.create_object(pt, [0] * 12, kind="array"))
                else:
                    call_args.append(self.create_object(cls_t, detail=f"arg{i}", kind="symbolic"))
            else:
                call_args.append(0)
        ret, err = self.call_va(self.img_base + rva, call_args, max_insns=max_insns)
        self.trace_enabled = False
        return {
            "rva": hex(rva),
            "va": hex(self.img_base + rva),
            "desc": desc,
            "ret": hex(ret),
            "err": err,
            "events": self.trace_events,
        }


def main() -> None:
    ap = argparse.ArgumentParser(description="jnirev Layer 1: Generic Offline Unicorn Mock-JVM / JNIEnv Emulator")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_probe = sub.add_parser("probe", help="Probe DLL exports, RegisterNatives, DefineClass, global handles, and JNI thunks")
    p_probe.add_argument("dll")
    p_probe.add_argument("--jar", default=None)
    p_probe.add_argument("--out", required=True)
    p_probe.add_argument("--dump-dir", default=None)
    p_probe.add_argument("--max-init", type=int, default=512)
    p_probe.add_argument("--patch-file", action="append", default=[],
                         help="Optional memory patch `RVA=path` (e.g. decrypted string pool) applied before probing")
    p_probe.add_argument("--patch-hex", action="append", default=[],
                         help="Optional byte patch `RVA=hexbytes` (e.g. 0xfc1291=01) applied before probing")
    p_probe.add_argument("--trace-globals", type=int, default=0,
                         help="Also trace first N registered natives to harvest lazy per-class global JNI handles")
    p_probe.add_argument("--no-dllmain", action="store_true", help="Skip DllMain(DLL_PROCESS_ATTACH) before JNI_OnLoad")
    p_probe.add_argument("--string-pool", default=None,
                         help="Optional decrypted string-pool binary for static RegisterNatives fallback")

    p_trace = sub.add_parser("trace", help="Trace a single native method RVA at Java/JNI level")
    p_trace.add_argument("dll")
    p_trace.add_argument("--rva", required=True)
    p_trace.add_argument("--desc", default="()V")
    p_trace.add_argument("--static", action="store_true")
    p_trace.add_argument("--this-cls", default="Target")
    p_trace.add_argument("--jar", default=None)
    p_trace.add_argument("--run-onload", action="store_true")
    p_trace.add_argument("--max-insns", type=int, default=1_500_000)

    args = ap.parse_args()
    if args.cmd == "probe":
        emu = JniMockJvm(args.dll, jar_path=args.jar, dump_dir=args.dump_dir)
        for spec in args.patch_file:
            rva_s, fpath = spec.split("=", 1)
            rva = int(rva_s, 0)
            va = rva if rva >= emu.img_base else (emu.img_base + rva)
            emu.mu.mem_write(va, open(fpath, "rb").read())
        for spec in args.patch_hex:
            rva_s, hstr = spec.split("=", 1)
            rva = int(rva_s, 0)
            va = rva if rva >= emu.img_base else (emu.img_base + rva)
            emu.mu.mem_write(va, bytes.fromhex(hstr))
        spool_bytes = open(args.string_pool, "rb").read() if args.string_pool else None
        session = emu.run_probe(
            max_init_calls=args.max_init,
            run_dllmain=not args.no_dllmain,
            trace_sample_for_globals=args.trace_globals,
            string_pool=spool_bytes,
        )
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(session, f, indent=2)
        print(f"[jnirev-emu] Probed {os.path.basename(args.dll)}:")
        print(f"  JNI thunks detected:   {len(session['thunks'])}")
        print(f"  Lazy getters resolved: {len(session.get('resolved_getters', {}))}")
        print(f"  Registered natives:    {len(session['registered_natives'])}")
        print(f"  Global JNI handles:    {len(session['global_handles'])}")
        print(f"  Defined classes:       {len(session['defined_classes'])}")
        print(f"  Classes touched:       {len(session['classes_seen'])}")
        print(f"  Strings created:       {len(emu.strings_created)}")
        print(f"  Probe calls ok/total:  {session['probe_log_summary']['ok']}/{session['probe_log_summary']['calls']}")
        print(f"  Saved session -> {args.out}")
    elif args.cmd == "trace":
        emu = JniMockJvm(args.dll, jar_path=args.jar)
        if args.run_onload and "JNI_OnLoad" in emu.exports:
            emu.call_va(emu.exports["JNI_OnLoad"], [emu.javavm_ptr, 0])
        res = emu.trace_method(int(args.rva, 0), desc=args.desc, is_static=args.static,
                               this_cls=args.this_cls, max_insns=args.max_insns)
        print(f"[jnirev-emu trace] RVA={res['rva']} ret={res['ret']} err={res['err']} events={len(res['events'])}")
        for ev in res["events"][:60]:
            print("  ", ev)


if __name__ == "__main__":
    main()
