"""
pe_env.py - Passive PE analysis, Win64 unwind/SEH metadata parsing, and synthetic
host-DLL image builder (reads host DLL files passively; never calls LoadLibrary).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import pefile


SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
DOWNLEVEL = os.path.join(SYS32, "downlevel")

# Standard PE constants
IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

UNW_FLAG_EHANDLER = 0x01
UNW_FLAG_UHANDLER = 0x02
UNW_FLAG_CHAININFO = 0x04


@dataclass
class SectionMeta:
    index: int
    name: str
    va: int
    vsize: int
    raw_ptr: int
    raw_size: int
    characteristics: int

    @property
    def va_end(self) -> int:
        return self.va + max(self.vsize, self.raw_size, 1)

    @property
    def aligned_vsize(self) -> int:
        sz = max(self.vsize, self.raw_size)
        return (sz + 0xFFF) & ~0xFFF if sz else 0x1000


@dataclass
class ScopeEntry:
    begin_rva: int
    end_rva: int
    handler_rva: int   # 1 == EXCEPTION_EXECUTE_HANDLER, else filter RVA
    target_rva: int


@dataclass
class RuntimeFunctionInfo:
    begin_rva: int
    end_rva: int
    unwind_rva: int
    flags: int
    frame_reg: int
    frame_offset: int  # already multiplied by 16
    handler_rva: int
    scopes: List[ScopeEntry] = field(default_factory=list)


@dataclass
class TargetPE:
    path: str
    raw_data: bytes
    image_base: int
    size_of_image: int
    size_of_headers: int
    entry_rva: int
    is_dll: bool
    is_64: bool
    dll_characteristics: int
    sections: List[SectionMeta]
    tls_callbacks: List[int]           # list of RVAs
    tls_dir_rva: int
    tls_callbacks_array_rva: int
    exc_dir: Tuple[int, int]           # (rva, size)
    imp_dir: Tuple[int, int]
    exp_dir: Tuple[int, int]
    reloc_dir: Tuple[int, int]
    rsrc_dir: Tuple[int, int]
    iat_dir: Tuple[int, int]
    orig_section_end_rva: int          # boundary before VMP sections
    vmp_sections: List[SectionMeta]    # sections identified as VMP-added
    orig_sections: List[SectionMeta]   # sections identified as original PE sections
    pe_imports: List[Tuple[str, List[Tuple[Optional[str], int]]]]  # (dll, [(name, ord)])

    def build_mapped_image(self) -> bytearray:
        buf = bytearray(self.size_of_image)
        hdr_sz = min(self.size_of_headers, len(self.raw_data), self.size_of_image)
        buf[:hdr_sz] = self.raw_data[:hdr_sz]
        for s in self.sections:
            if s.raw_size > 0 and s.raw_ptr > 0:
                copy_sz = min(s.raw_size, len(self.raw_data) - s.raw_ptr, self.size_of_image - s.va)
                if copy_sz > 0:
                    buf[s.va : s.va + copy_sz] = self.raw_data[s.raw_ptr : s.raw_ptr + copy_sz]
        return buf

    def section_for_rva(self, rva: int) -> Optional[SectionMeta]:
        for s in self.sections:
            if s.va <= rva < s.va + s.aligned_vsize:
                return s
        return None

    def is_in_vmp_section(self, rva: int) -> bool:
        for s in self.vmp_sections:
            if s.va <= rva < s.va + s.aligned_vsize:
                return True
        return False

    def is_in_orig_code_section(self, rva: int) -> bool:
        for s in self.orig_sections:
            if (s.characteristics & IMAGE_SCN_MEM_EXECUTE) and (s.va <= rva < s.va + s.aligned_vsize):
                return True
        return False


def _align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def load_target_pe(path: str) -> TargetPE:
    with open(path, "rb") as f:
        raw = f.read()

    pe = pefile.PE(data=raw, fast_load=True)
    is_64 = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
    if not is_64:
        raise ValueError("Only PE32+ (x86-64) binaries are currently supported")

    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
        ]
    )

    oh = pe.OPTIONAL_HEADER
    img_base = oh.ImageBase
    size_of_image = _align_up(oh.SizeOfImage, 0x1000)
    size_of_headers = oh.SizeOfHeaders
    entry_rva = oh.AddressOfEntryPoint
    is_dll = bool(pe.FILE_HEADER.Characteristics & IMAGE_FILE_DLL)

    sections: List[SectionMeta] = []
    for idx, s in enumerate(pe.sections):
        nm = s.Name.rstrip(b"\x00").decode("latin1", errors="replace")
        sections.append(
            SectionMeta(
                index=idx,
                name=nm,
                va=s.VirtualAddress,
                vsize=s.Misc_VirtualSize,
                raw_ptr=s.PointerToRawData,
                raw_size=s.SizeOfRawData,
                characteristics=s.Characteristics,
            )
        )

    def get_dd(idx: int) -> Tuple[int, int]:
        if idx < len(oh.DATA_DIRECTORY):
            d = oh.DATA_DIRECTORY[idx]
            return (d.VirtualAddress, d.Size)
        return (0, 0)

    exp_dir = get_dd(0)
    imp_dir = get_dd(1)
    rsrc_dir = get_dd(2)
    exc_dir = get_dd(3)
    reloc_dir = get_dd(5)
    tls_dir = get_dd(9)
    iat_dir = get_dd(12)

    tls_callbacks: List[int] = []
    tls_callbacks_array_rva = 0
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS is not None:
        cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if cb_va and cb_va > img_base:
            tls_callbacks_array_rva = cb_va - img_base
            try:
                off = pe.get_offset_from_rva(tls_callbacks_array_rva)
                while off is not None and off + 8 <= len(raw):
                    v = struct.unpack_from("<Q", raw, off)[0]
                    if v == 0:
                        break
                    tls_callbacks.append(v - img_base)
                    off += 8
            except Exception:
                pass

    pe_imports: List[Tuple[str, List[Tuple[Optional[str], int]]]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_nm = entry.dll.decode("latin1", errors="replace")
            fns = []
            for imp in entry.imports:
                fn_nm = imp.name.decode("latin1", errors="replace") if imp.name else None
                fns.append((fn_nm, imp.ordinal or 0))
            pe_imports.append((dll_nm, fns))

    # Classify VMP-added sections vs original sections.
    # In VMP 3.x packed PEs:
    #   - Original sections (.text, .rdata, .data, .pdata, .tls, .fptable, .buildid, etc.) come first
    #     and typically have raw_size == 0 when cpPack is enabled.
    #   - Then VMP appends 2 or 3 sections:
    #       vmp0 (code/VM, often raw_size==0 when packed, exec),
    #       vmp1 (tiny RW data/IAT, raw_size 0x200..0x1000, non-exec),
    #       vmp2 (large RWX/RX loader + packed payload, contains EP and/or TLS[0]).
    #   - Finally .reloc and/or .rsrc at the end.
    ep_sec_idx = None
    for s in sections:
        if s.va <= entry_rva < s.va + s.aligned_vsize:
            ep_sec_idx = s.index
            break
    if ep_sec_idx is None and tls_callbacks:
        for s in sections:
            if s.va <= tls_callbacks[0] < s.va + s.aligned_vsize:
                ep_sec_idx = s.index
                break

    vmp_indices = set()
    if ep_sec_idx is not None:
        vmp_indices.add(ep_sec_idx)
        # Walk backwards from ep_sec_idx to include vmp1 (small RW non-standard) and vmp0 (large exec non-standard)
        std_names = {
            ".text", ".rdata", ".data", ".pdata", ".tls", ".bss", ".idata",
            ".edata", ".rsrc", ".reloc", ".fptable", ".buildid", ".crt", ".xdata",
            ".00cfg", "_RDATA", ".gfids", ".retplne",
        }
        # In VMP packed binaries with 3 VMP sections:
        #   ep_sec_idx   = vmp2 (loader + packed blobs)
        #   ep_sec_idx-1 = vmp1 (small RW stub import/data section, raw_size > 0)
        #   ep_sec_idx-2 = vmp0 (VM code section, exec, usually raw_size == 0 and large or non-standard name)
        if ep_sec_idx >= 1:
            s_prev = sections[ep_sec_idx - 1]
            if s_prev.name.lower() not in std_names:
                vmp_indices.add(ep_sec_idx - 1)
                if ep_sec_idx >= 2:
                    s_prev2 = sections[ep_sec_idx - 2]
                    if s_prev2.name.lower() not in std_names:
                        vmp_indices.add(ep_sec_idx - 2)

    vmp_sections = [s for s in sections if s.index in vmp_indices]
    orig_sections = [
        s for s in sections
        if s.index not in vmp_indices and s.name.lower() not in (".reloc", ".rsrc")
    ]
    orig_end_rva = min((s.va for s in vmp_sections), default=size_of_image)

    return TargetPE(
        path=path,
        raw_data=raw,
        image_base=img_base,
        size_of_image=size_of_image,
        size_of_headers=size_of_headers,
        entry_rva=entry_rva,
        is_dll=is_dll,
        is_64=is_64,
        dll_characteristics=oh.DllCharacteristics,
        sections=sections,
        tls_callbacks=tls_callbacks,
        tls_dir_rva=tls_dir[0],
        tls_callbacks_array_rva=tls_callbacks_array_rva,
        exc_dir=exc_dir,
        imp_dir=imp_dir,
        exp_dir=exp_dir,
        reloc_dir=reloc_dir,
        rsrc_dir=rsrc_dir,
        iat_dir=iat_dir,
        orig_section_end_rva=orig_end_rva,
        vmp_sections=vmp_sections,
        orig_sections=orig_sections,
        pe_imports=pe_imports,
    )


def parse_runtime_function(mem_reader, img_base: int, exc_dir: Tuple[int, int], target_rva: int) -> Optional[RuntimeFunctionInfo]:
    """
    Binary-search the x64 IMAGE_DIRECTORY_ENTRY_EXCEPTION (.pdata) in live memory
    for a RUNTIME_FUNCTION covering target_rva, and parse its UNWIND_INFO & C_SCOPE_TABLE.
    mem_reader(va, size) -> bytes.
    """
    exc_rva, exc_sz = exc_dir
    if not exc_rva or exc_sz < 12:
        return None
    count = exc_sz // 12
    lo, hi = 0, count - 1
    found = None
    while lo <= hi:
        mid = (lo + hi) >> 1
        raw = mem_reader(img_base + exc_rva + mid * 12, 12)
        if len(raw) < 12:
            return None
        b, e, u = struct.unpack("<3I", raw)
        if target_rva < b:
            hi = mid - 1
        elif target_rva >= e:
            lo = mid + 1
        else:
            found = (b, e, u)
            break
    if found is None:
        return None

    b, e, u_rva = found
    # Follow UNW_FLAG_CHAININFO if present (at most 8 hops)
    cur_u = u_rva
    for _ in range(8):
        hdr = mem_reader(img_base + cur_u, 4)
        if len(hdr) < 4:
            return None
        ver_flags, _prolog, cnt_codes, frame_byte = hdr
        flags = (ver_flags >> 3) & 0x1F
        frame_reg = frame_byte & 0x0F
        frame_off = ((frame_byte >> 4) & 0x0F) * 16
        codes_aligned = (cnt_codes + 1) & ~1
        tail_rva = cur_u + 4 + codes_aligned * 2

        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
            tail = mem_reader(img_base + tail_rva, 8)
            if len(tail) < 8:
                return None
            handler_rva, scope_cnt = struct.unpack("<2I", tail)
            scopes: List[ScopeEntry] = []
            if 0 < scope_cnt <= 256:
                sc_bytes = mem_reader(img_base + tail_rva + 8, scope_cnt * 16)
                for i in range(len(sc_bytes) // 16):
                    sb, se, sh, st = struct.unpack_from("<4I", sc_bytes, i * 16)
                    scopes.append(ScopeEntry(sb, se, sh, st))
            return RuntimeFunctionInfo(
                begin_rva=b,
                end_rva=e,
                unwind_rva=cur_u,
                flags=flags,
                frame_reg=frame_reg,
                frame_offset=frame_off,
                handler_rva=handler_rva,
                scopes=scopes,
            )
        if flags & UNW_FLAG_CHAININFO:
            ch = mem_reader(img_base + tail_rva, 12)
            if len(ch) < 12:
                return None
            _, _, cur_u = struct.unpack("<3I", ch)
            continue
        break
    return None


@dataclass
class SynthDLL:
    name: str
    full_path: str
    base: int
    size: int
    image: bytearray
    eat_rva: int
    eat_size: int
    # stub_va -> (dll_name, func_name, ordinal)
    export_va_map: Dict[int, Tuple[str, str, int]]
    # eat_entry_va -> (dll_name, func_name, ordinal, stub_va)
    eat_addr_map: Dict[int, Tuple[str, str, int, int]]
    # func_name -> stub_va
    name_to_va: Dict[str, int]
    # ordinal -> stub_va
    ord_to_va: Dict[int, int]
    # (for ntdll) ssn -> func_name
    ssn_to_name: Dict[int, str]


_HOST_EXPORT_CACHE: Dict[str, Tuple[int, List[Tuple[Optional[str], int, Optional[int], int]]]] = {}


def parse_host_dll_exports(dll_path: str) -> Tuple[int, List[Tuple[Optional[str], int, Optional[int], int]]]:
    """
    Passively parse exports of a host Windows DLL from disk (never LoadLibrary).
    Returns (ordinal_base, [(name_or_None, ordinal, ssn_or_None, real_rva), ...]).
    For ntdll.dll, extracts exact real x64 SSNs from stub bytes `4c 8b d1 b8 <ssn>`.
    """
    key = dll_path.lower()
    if key in _HOST_EXPORT_CACHE:
        return _HOST_EXPORT_CACHE[key]

    pe = pefile.PE(dll_path, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT") or pe.DIRECTORY_ENTRY_EXPORT is None:
        res = (1, [])
        _HOST_EXPORT_CACHE[key] = res
        return res

    is_ntdll = os.path.basename(key) == "ntdll.dll"
    exp = pe.DIRECTORY_ENTRY_EXPORT
    ord_base = exp.struct.Base
    raw = pe.__data__
    entries: List[Tuple[Optional[str], int, Optional[int], int]] = []

    for sym in exp.symbols:
        nm = sym.name.decode("ascii", errors="replace") if sym.name else None
        ssn = None
        real_rva = int(sym.address or 0)
        if is_ntdll and real_rva and not sym.forwarder:
            try:
                off = pe.get_offset_from_rva(real_rva)
                if off is not None and off + 16 <= len(raw):
                    b = raw[off : off + 16]
                    if b[0:4] == b"\x4c\x8b\xd1\xb8":
                        ssn = struct.unpack_from("<I", b, 4)[0]
            except Exception:
                pass
        entries.append((nm, sym.ordinal, ssn, real_rva))

    res = (ord_base, entries)
    _HOST_EXPORT_CACHE[key] = res
    return res


def resolve_host_dll_path(dll_name: str) -> Optional[str]:
    """Find a host Windows DLL on disk for passive export-table parsing."""
    sl = dll_name.lower().strip()
    if not sl.endswith((".dll", ".drv", ".ocx", ".exe")):
        sl += ".dll"

    candidates = [
        os.path.join(DOWNLEVEL, sl),
        os.path.join(SYS32, sl),
    ]
    if sl.startswith("api-ms-win-crt-"):
        candidates.append(os.path.join(SYS32, "ucrtbase.dll"))
    elif sl.startswith("api-ms-win-core-"):
        candidates.append(os.path.join(SYS32, "kernelbase.dll"))
        candidates.append(os.path.join(SYS32, "kernel32.dll"))
    elif sl.startswith("ext-ms-win-"):
        candidates.append(os.path.join(SYS32, "kernelbase.dll"))

    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def build_synthetic_dll(
    dll_label: str,
    full_path: Optional[str],
    base: int,
    extra_exports: Optional[List[str]] = None,
) -> SynthDLL:
    """
    Build a clean, valid PE32+ in-memory DLL image with:
      - Valid DOS + PE headers
      - Sorted Export Directory (ENT binary-searchable by VMP's LoaderGetProcAddress)
      - Real host Windows SSN stubs for ntdll.dll (`4c 8b d1 b8 <ssn> 0f 05 c3`)
      - Clean non-hooked x64 stubs for all other DLL exports
    """
    is_ntdll = dll_label.lower() in ("ntdll.dll", "ntdll")
    if full_path and os.path.isfile(full_path):
        ord_base, raw_entries = parse_host_dll_exports(full_path)
    else:
        ord_base = 1
        raw_entries = []

    # Map ordinal_idx -> (name, ssn, real_rva)
    by_oidx: Dict[int, Tuple[Optional[str], Optional[int], int]] = {}
    max_oidx = -1
    existing_names = set()
    for nm, ord_v, ssn, real_rva in raw_entries:
        oidx = ord_v - ord_base
        if oidx < 0:
            continue
        by_oidx[oidx] = (nm, ssn, real_rva)
        if oidx > max_oidx:
            max_oidx = oidx
        if nm:
            existing_names.add(nm)

    if extra_exports:
        for nm in extra_exports:
            if nm not in existing_names:
                max_oidx += 1
                by_oidx[max_oidx] = (nm, None, 0)
                existing_names.add(nm)

    num_funcs = max(max_oidx + 1, 1)
    named: List[Tuple[bytes, int]] = []
    for oidx, (nm, _ssn, _rrva) in by_oidx.items():
        if nm:
            named.append((nm.encode("ascii", errors="replace"), oidx))
    # PE Export Name Table MUST be lexicographically sorted for binary search!
    named.sort(key=lambda x: x[0])

    # Compute section sizes cleanly
    eat_rva = 0x260
    ent_rva = eat_rva + num_funcs * 4
    eot_rva = ent_rva + len(named) * 4
    str_rva = (eot_rva + len(named) * 2 + 15) & ~15

    str_total = sum(len(nb) + 1 for nb, _ in named) + 0x100
    exp_end = _align_up(str_rva + str_total, 0x1000)
    stub_base_rva = exp_end
    stub_stride = 0x20 if is_ntdll else 0x10
    rsrc_rva = _align_up(stub_base_rva + num_funcs * stub_stride, 0x1000)
    # Include a minimal version string resource for ntdll so LoaderParseOSBuildBumber succeeds if ever reached
    rsrc_sz = 0x1000 if is_ntdll else 0
    img_sz = rsrc_rva + rsrc_sz

    buf = bytearray(img_sz)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)         # Machine = AMD64
    struct.pack_into("<H", buf, 0x86, 2)              # NumberOfSections
    struct.pack_into("<H", buf, 0x94, 0xF0)           # SizeOfOptionalHeader
    struct.pack_into("<H", buf, 0x96, 0x2022)         # Characteristics = EXECUTABLE | DLL
    struct.pack_into("<H", buf, 0x98, 0x20B)          # Magic = PE32+
    struct.pack_into("<Q", buf, 0xB0, base)           # ImageBase
    struct.pack_into("<I", buf, 0xB8, 0x1000)         # SectionAlignment
    struct.pack_into("<I", buf, 0xBC, 0x200)          # FileAlignment
    struct.pack_into("<I", buf, 0xD0, img_sz)         # SizeOfImage
    struct.pack_into("<I", buf, 0xD4, 0x200)          # SizeOfHeaders
    struct.pack_into("<I", buf, 0x104, 16)            # NumberOfRvaAndSizes
    # DataDirectory[EXPORT] @ 0x108
    struct.pack_into("<II", buf, 0x108, 0x200, exp_end - 0x200)
    if is_ntdll:
        # DataDirectory[RESOURCE] @ 0x118
        struct.pack_into("<II", buf, 0x118, rsrc_rva, rsrc_sz)
        ver_str = "FileVersion\x00\x0010.0.19045.4046\x00".encode("utf-16le")
        buf[rsrc_rva : rsrc_rva + len(ver_str)] = ver_str

    dll_nm_b = dll_label.encode("ascii", errors="replace") + b"\x00"
    buf[0x228 : 0x228 + len(dll_nm_b)] = dll_nm_b

    # IMAGE_EXPORT_DIRECTORY @ 0x200
    struct.pack_into(
        "<IIIIIIIIII",
        buf,
        0x200,
        0,              # Characteristics
        0,              # TimeDateStamp
        0,              # Major/MinorVersion
        0x228,          # Name RVA
        ord_base,       # Base
        num_funcs,      # NumberOfFunctions
        len(named),     # NumberOfNames
        eat_rva,        # AddressOfFunctions
        ent_rva,        # AddressOfNames
        eot_rva,        # AddressOfNameOrdinals
    )

    export_va_map: Dict[int, Tuple[str, str, int]] = {}
    eat_addr_map: Dict[int, Tuple[str, str, int, int]] = {}
    name_to_va: Dict[str, int] = {}
    ord_to_va: Dict[int, int] = {}
    ssn_to_name: Dict[int, str] = {}

    # Fallback SSN counter for any synthetic Zw/Nt export without a real SSN
    synth_ssn = 0xF000

    # CRITICAL for VMProtect 3.8+ (\KnownDlls\ntdll.dll SSN resolution):
    # Real Windows ntdll.dll lays out ALL Zw* exports in ascending RVA order (including
    # ZwQuerySystemTime at slot 0x5A which redirects via jmp rather than `mov eax, ssn`),
    # AND each Nt* alias shares the EXACT same stub RVA as its Zw* counterpart!
    # Preserving the exact host RVA ordering guarantees VMP's sorted-Zw-index == real SSN!
    oidx_to_stub_rva: Dict[int, int] = {}

    if is_ntdll:
        zw_list = []
        for oidx, (nm, real_ssn, real_rva) in by_oidx.items():
            if nm and nm.startswith("Zw") and real_rva > 0:
                zw_list.append((real_rva, oidx, nm, real_ssn))
        zw_list.sort(key=lambda x: x[0])

        real_rva_to_stub_rva: Dict[int, int] = {}
        cursor = 0
        for real_rva, oidx, nm, real_ssn in zw_list:
            srva = stub_base_rva + cursor * stub_stride
            oidx_to_stub_rva[oidx] = srva
            real_rva_to_stub_rva[real_rva] = srva
            cursor += 1

        # Second pass: Nt* aliases share their Zw* stub RVA (identical to real ntdll!),
        # and all other exports go sequentially after the Zw* block.
        for oidx in range(num_funcs):
            if oidx in oidx_to_stub_rva or oidx not in by_oidx:
                continue
            nm, real_ssn, real_rva = by_oidx[oidx]
            if real_rva and real_rva in real_rva_to_stub_rva:
                oidx_to_stub_rva[oidx] = real_rva_to_stub_rva[real_rva]
            else:
                oidx_to_stub_rva[oidx] = stub_base_rva + cursor * stub_stride
                cursor += 1

        needed_rsrc_rva = _align_up(stub_base_rva + cursor * stub_stride, 0x1000)
        if needed_rsrc_rva > rsrc_rva:
            delta_sz = needed_rsrc_rva - rsrc_rva
            rsrc_rva = needed_rsrc_rva
            img_sz = rsrc_rva + rsrc_sz
            buf.extend(b"\x00" * delta_sz)
            struct.pack_into("<I", buf, 0xD0, img_sz)
            struct.pack_into("<II", buf, 0x118, rsrc_rva, rsrc_sz)
            ver_str = "FileVersion\x00\x0010.0.19045.4046\x00".encode("utf-16le")
            buf[rsrc_rva : rsrc_rva + len(ver_str)] = ver_str
    else:
        for oidx in range(num_funcs):
            if oidx in by_oidx:
                oidx_to_stub_rva[oidx] = stub_base_rva + oidx * stub_stride

    for oidx in range(num_funcs):
        info = by_oidx.get(oidx)
        if info is None:
            continue
        nm, real_ssn, _real_rva = info
        ord_v = ord_base + oidx
        fn_str = nm if nm else f"Ordinal_{ord_v}"
        stub_rva = oidx_to_stub_rva[oidx]
        stub_va = base + stub_rva

        struct.pack_into("<I", buf, eat_rva + oidx * 4, stub_rva)
        # Prefer Nt* name in export_va_map when Nt* and Zw* share a stub_va
        if stub_va not in export_va_map or fn_str.startswith("Nt"):
            export_va_map[stub_va] = (dll_label, fn_str, ord_v)
        eat_addr_map[base + eat_rva + oidx * 4] = (dll_label, fn_str, ord_v, stub_va)
        ord_to_va[ord_v] = stub_va
        if nm:
            name_to_va[nm] = stub_va

        if is_ntdll and real_ssn is not None:
            # Exact Windows 10/11 ntdll syscall stub:
            #   4C 8B D1                 mov r10, rcx
            #   B8 <ssn>                 mov eax, ssn
            #   F6 04 25 08 03 FE 7F 01  test byte ptr [0x7FFE0308], 1
            #   75 03                    jne +3
            #   0F 05                    syscall
            #   C3                       ret
            #   CD 2E                    int 0x2e
            #   C3                       ret
            stub = (
                b"\x4c\x8b\xd1\xb8"
                + struct.pack("<I", real_ssn)
                + b"\xf6\x04\x25\x08\x03\xfe\x7f\x01\x75\x03\x0f\x05\xc3\xcd\x2e\xc3"
            )
            buf[stub_rva : stub_rva + len(stub)] = stub
            if real_ssn not in ssn_to_name or fn_str.startswith("Nt"):
                ssn_to_name[real_ssn] = fn_str
        elif is_ntdll and fn_str.startswith(("Nt", "Zw")):
            # e.g. ZwQuerySystemTime (no SSN; uses 0x5A slot in host ntdll)
            if buf[stub_rva : stub_rva + 4] == b"\x00\x00\x00\x00":
                sc = synth_ssn
                synth_ssn += 1
                stub = (
                    b"\x4c\x8b\xd1\xb8"
                    + struct.pack("<I", sc)
                    + b"\x0f\x05\xc3"
                )
                buf[stub_rva : stub_rva + len(stub)] = stub
                ssn_to_name[sc] = fn_str
        else:
            # Clean standard x64 function prologue (passes anti-inline-hook & INT3 checks)
            stub = b"\x48\x89\x5c\x24\x08\x48\x89\x74\x24\x10\x57\x48\x83\xec\x20\xc3"
            buf[stub_rva : stub_rva + len(stub)] = stub

    cur_str = str_rva
    for ni, (nb, oidx) in enumerate(named):
        struct.pack_into("<I", buf, ent_rva + ni * 4, cur_str)
        struct.pack_into("<H", buf, eot_rva + ni * 2, oidx)
        s_b = nb + b"\x00"
        buf[cur_str : cur_str + len(s_b)] = s_b
        cur_str += len(s_b)

    return SynthDLL(
        name=dll_label,
        full_path=full_path or "",
        base=base,
        size=img_sz,
        image=buf,
        eat_rva=eat_rva,
        eat_size=num_funcs * 4,
        export_va_map=export_va_map,
        eat_addr_map=eat_addr_map,
        name_to_va=name_to_va,
        ord_to_va=ord_to_va,
        ssn_to_name=ssn_to_name,
    )
