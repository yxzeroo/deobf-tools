"""
pe_rebuild.py - Clean PE32+ image rebuilder for unpacked VMProtect 3.6-3.10.1 binaries.

Reconstructs a valid, spec-compliant PE32+ executable/DLL from the Unicorn unpacked
memory dump and recovered import/thunk metadata:
  - Preserves intact in-place original IAT tables (for pack-only binaries) by pointing
    new IMAGE_IMPORT_DESCRIPTOR.FirstThunk directly at them
  - Appends a clean .idata2 section holding:
      * Import Descriptors, ILTs, clean IAT slots, DLL/API name strings
      * Tiny executable PLT trampolines (`jmp [rip+iat]` / `mov reg, [rip+iat]; ret`)
        ONLY when a 5-byte callsite cannot fit a 6/7-byte inline instruction
  - Patches every recovered VMP import-protection callsite in .text back to clean
    `call [rip+iat]`, `jmp [rip+iat]`, or `mov reg, [rip+iat]`
  - Redirects scattered RIP-relative references to direct IAT slots
  - Fixes AddressOfEntryPoint, filters VMP loader callbacks out of TLS Directory,
    restores original .pdata Exception Directory when no VMP code remains,
    clears invalid Security/BoundImport/BaseReloc directories and disables ASLR
    (since VMP stripped original fixups), and writes a 1:1 flat virtual-mapped PE.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import capstone
import pefile
from capstone import x86 as cs_x86

from emu_loader import UnpackTraceResult
from import_fix import DirectIatSlot, ImportRecoveryResult, REG_ENC_IDX, ThunkPatch, _extract_pdata_functions
from pe_env import (
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
    IMAGE_FILE_RELOCS_STRIPPED,
    TargetPE,
)


def _align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


@dataclass
class RebuildSummary:
    output_path: str
    output_size: int
    import_dll_count: int
    import_func_count: int
    inplace_iat_runs: int
    dethunked_inline: int
    dethunked_via_plt: int
    redirected_direct_refs: int
    unpatched_thunks: int
    unredirected_scattered_iat: int
    tls_callbacks_kept: List[int]
    tls_callbacks_removed: List[int]
    exception_dir_restored_to_orig_pdata: bool
    pefile_verified: bool
    pefile_error: Optional[str] = None


def _group_inplace_iat_runs(
    unpacked: bytearray,
    direct_slots: List[DirectIatSlot],
) -> Tuple[List[Tuple[str, List[DirectIatSlot]]], List[DirectIatSlot]]:
    """
    Partition `direct_slots` into:
      - `inplace_runs`: contiguous 8-byte-strided runs belonging to a single DLL whose
        immediately following 8 bytes in `unpacked` are `0x0000000000000000` (intact
        original PE IAT blocks that Windows loader can bind directly in-place!).
      - `scattered`: remaining direct slots that don't have a clean null-terminated block.
    """
    if not direct_slots:
        return ([], [])

    slots_sorted = sorted(direct_slots, key=lambda s: s.rva)
    inplace_runs: List[Tuple[str, List[DirectIatSlot]]] = []
    scattered: List[DirectIatSlot] = []

    i = 0
    n = len(slots_sorted)
    while i < n:
        j = i + 1
        dll_low = slots_sorted[i].dll.lower()
        while (
            j < n
            and slots_sorted[j].rva == slots_sorted[j - 1].rva + 8
            and slots_sorted[j].dll.lower() == dll_low
        ):
            j += 1
        run = slots_sorted[i:j]
        term_rva = run[-1].rva + 8
        has_zero_term = (
            term_rva + 8 <= len(unpacked)
            and unpacked[term_rva : term_rva + 8] == b"\x00" * 8
        )
        # Also verify the 8 bytes BEFORE run don't collide with another live slot (already guaranteed by sort)
        if has_zero_term:
            inplace_runs.append((run[0].dll, run))
        else:
            scattered.extend(run)
        i = j

    return (inplace_runs, scattered)


def _rewrite_rip_refs(
    target: TargetPE,
    vmem: bytearray,
    slot_redirect_map: Dict[int, int],
) -> Tuple[int, Set[int]]:
    """
    Scan original executable sections (function-by-function via .pdata, plus uncovered
    non-padding islands so dead virtualized junk never truncates Capstone linear decode!)
    for RIP-relative memory operands targeting any RVA in `slot_redirect_map` and rewrite
    their disp32 to the new clean IAT slot RVA.
    Returns (total_rewrites, set_of_redirected_old_rvas).
    """
    if not slot_redirect_map:
        return (0, set())

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rewrites = 0
    touched_old: Set[int] = set()
    visited_insns: Set[int] = set()

    def scan_range(rva_lo: int, rva_hi: int) -> None:
        nonlocal rewrites
        cur = rva_lo
        while cur < rva_hi:
            dec = list(md.disasm(bytes(vmem[cur : min(cur + 16, rva_hi)]), target.image_base + cur, count=1))
            if not dec:
                cur += 1
                continue
            ins = dec[0]
            ins_rva = cur
            cur += ins.size
            if ins_rva in visited_insns:
                continue
            visited_insns.add(ins_rva)
            for op in ins.operands:
                if op.type == cs_x86.X86_OP_MEM and op.mem.base == cs_x86.X86_REG_RIP:
                    tgt_rva = ins_rva + ins.size + op.mem.disp
                    if tgt_rva in slot_redirect_map:
                        new_slot = slot_redirect_map[tgt_rva]
                        new_disp = new_slot - (ins_rva + ins.size)
                        if -0x80000000 <= new_disp <= 0x7FFFFFFF:
                            old_b = struct.pack("<i", op.mem.disp)
                            pos_d = ins.bytes.rfind(old_b)
                            if pos_d >= 1:
                                struct.pack_into("<i", vmem, ins_rva + pos_d, new_disp)
                                rewrites += 1
                                touched_old.add(tgt_rva)

    pdata_funcs = _extract_pdata_functions(target, bytes(vmem))
    for b, e in pdata_funcs:
        scan_range(b, e)

    # Also scan any non-padding code not covered by .pdata
    covered = sorted(pdata_funcs)
    merged: List[Tuple[int, int]] = []
    for lo, hi in covered:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    for s in target.orig_sections:
        if not (s.characteristics & 0x20000000):
            continue
        sec_lo = s.va
        sec_hi = min(s.va + (s.vsize or s.aligned_vsize), len(vmem))
        cursor = sec_lo
        for lo, hi in merged:
            if hi <= sec_lo or lo >= sec_hi:
                continue
            if lo > cursor:
                scan_range(cursor, min(lo, sec_hi))
            cursor = max(cursor, hi)
        if cursor < sec_hi:
            scan_range(cursor, sec_hi)

    return (rewrites, touched_old)


def rebuild_pe(
    target: TargetPE,
    trace: UnpackTraceResult,
    imp_res: ImportRecoveryResult,
    output_path: str,
    oep_is_virtualized: bool = False,
) -> RebuildSummary:
    vmem = bytearray(trace.unpacked_image)
    base_img_sz = _align_up(len(vmem), 0x1000)
    if len(vmem) < base_img_sz:
        vmem.extend(b"\x00" * (base_img_sz - len(vmem)))

    # 1. Partition direct IAT slots into intact in-place runs vs scattered slots
    inplace_runs, scattered_slots = _group_inplace_iat_runs(vmem, imp_res.direct_iat_slots)

    # 2. Collect all imports that need clean IAT slots inside .idata2
    #    (everything from thunk_patches + scattered_slots; plus keep any leftover imports for completeness)
    idata_imports_by_dll: Dict[str, Tuple[str, Dict[str, int]]] = {}

    def add_idata_imp(dll: str, func: str, ord_v: int) -> None:
        k = dll.lower()
        if k not in idata_imports_by_dll:
            idata_imports_by_dll[k] = (dll, {})
        idata_imports_by_dll[k][1][func] = int(ord_v)

    for tp in imp_res.thunk_patches:
        add_idata_imp(tp.dll, tp.func, tp.ordinal)
    for sl in scattered_slots:
        add_idata_imp(sl.dll, sl.func, sl.ordinal)

    # Check if we need any executable PLT trampolines for short (<6B CALL/JMP or <7B MOV) thunks
    short_thunks: List[ThunkPatch] = []
    for tp in imp_res.thunk_patches:
        if tp.kind in ("CALL_API", "JMP_API") and tp.span < 6:
            short_thunks.append(tp)
        elif tp.kind == "MOV_REG_API" and tp.span < 7:
            short_thunks.append(tp)

    # Compute exact size needed for .idata2 section
    total_descs = len(inplace_runs) + len(idata_imports_by_dll)
    total_ilt_entries = (
        sum(len(run) + 1 for _, run in inplace_runs)
        + sum(len(fn_map) + 1 for _, fn_map in idata_imports_by_dll.values())
    )
    total_iat_entries = sum(len(fn_map) + 1 for _, fn_map in idata_imports_by_dll.values())

    # Estimate string pool size generously
    str_est = 0x400
    for dll_disp, run in inplace_runs:
        str_est += len(dll_disp) + 4
        for s in run:
            str_est += len(s.func) + 6
    for dll_disp, fn_map in idata_imports_by_dll.values():
        str_est += len(dll_disp) + 4
        for fn in fn_map:
            str_est += len(fn) + 6

    desc_sz = _align_up((total_descs + 2) * 20, 0x100)
    iat_sz  = _align_up((total_iat_entries + 4) * 8, 0x100)
    ilt_sz  = _align_up((total_ilt_entries + 4) * 8, 0x100)
    plt_sz  = _align_up(max(len(short_thunks) * 16, 0x100), 0x100) if short_thunks else 0
    str_sz  = _align_up(str_est, 0x1000)

    idata_rva = base_img_sz
    desc_off  = idata_rva
    iat_off   = desc_off + desc_sz
    ilt_off   = iat_off + iat_sz
    plt_off   = ilt_off + ilt_sz
    str_off   = plt_off + plt_sz
    idata_sz  = _align_up((str_off - idata_rva) + str_sz, 0x1000)

    vmem.extend(b"\x00" * idata_sz)
    new_img_sz = idata_rva + idata_sz

    # 3. Populate .idata2 (Descriptors, ILTs, IATs, Strings)
    desc_idx = 0
    iat_cur = iat_off
    ilt_cur = ilt_off
    str_cur = str_off

    def write_dll_name(dll_disp: str) -> int:
        nonlocal str_cur
        rva = str_cur
        b = dll_disp.encode("ascii", errors="replace") + b"\x00"
        vmem[str_cur : str_cur + len(b)] = b
        str_cur = (str_cur + len(b) + 1) & ~1
        return rva

    def make_thunk_val(func_nm: str, ord_v: int) -> int:
        nonlocal str_cur
        if func_nm.startswith("Ordinal_"):
            return (1 << 63) | (ord_v & 0xFFFF)
        rva = str_cur
        struct.pack_into("<H", vmem, str_cur, ord_v & 0xFFFF)
        fb = func_nm.encode("ascii", errors="replace") + b"\x00"
        vmem[str_cur + 2 : str_cur + 2 + len(fb)] = fb
        str_cur = (str_cur + 2 + len(fb) + 1) & ~1
        return rva

    # 3a. Emit descriptors for intact in-place IAT runs (e.g. pack_only binaries!)
    for dll_disp, run in inplace_runs:
        dll_name_rva = write_dll_name(dll_disp)
        oft_start = ilt_cur
        ft_start = run[0].rva
        for slot in run:
            tval = make_thunk_val(slot.func, slot.ordinal)
            struct.pack_into("<Q", vmem, ilt_cur, tval)
            # Overwrite original in-place IAT slot with IMAGE_IMPORT_BY_NAME RVA / ordinal
            # so Windows PE loader snaps it cleanly on load!
            struct.pack_into("<Q", vmem, slot.rva, tval)
            ilt_cur += 8
        # Null terminator in ILT (and original IAT already has 8 zero bytes at run[-1].rva + 8)
        ilt_cur += 8
        struct.pack_into("<IIIII", vmem, desc_off + desc_idx * 20, oft_start, 0, 0, dll_name_rva, ft_start)
        desc_idx += 1

    # 3b. Emit descriptors & clean IAT slots in .idata2 for thunked + scattered imports
    clean_iat_rva_map: Dict[Tuple[str, str], int] = {}
    for dll_key in sorted(idata_imports_by_dll.keys()):
        dll_disp, fn_map = idata_imports_by_dll[dll_key]
        dll_name_rva = write_dll_name(dll_disp)
        ft_start = iat_cur
        oft_start = ilt_cur
        for func_nm in sorted(fn_map.keys()):
            ord_v = fn_map[func_nm]
            tval = make_thunk_val(func_nm, ord_v)
            struct.pack_into("<Q", vmem, iat_cur, tval)
            struct.pack_into("<Q", vmem, ilt_cur, tval)
            clean_iat_rva_map[(dll_key, func_nm)] = iat_cur
            iat_cur += 8
            ilt_cur += 8
        iat_cur += 8
        ilt_cur += 8
        struct.pack_into("<IIIII", vmem, desc_off + desc_idx * 20, oft_start, 0, 0, dll_name_rva, ft_start)
        desc_idx += 1

    # 4. Patch all recovered VMP import thunks inside .text!
    dethunked_inline = 0
    dethunked_via_plt = 0
    unpatched_thunks = 0
    plt_cur = plt_off

    for tp in imp_res.thunk_patches:
        slot_rva = clean_iat_rva_map.get((tp.dll.lower(), tp.func))
        if slot_rva is None:
            unpatched_thunks += 1
            continue
        s_rva = tp.start_rva
        e_rva = tp.end_rva
        span = tp.span

        if tp.kind == "CALL_API":
            if span >= 6:
                disp = slot_rva - (s_rva + 6)
                if -0x80000000 <= disp <= 0x7FFFFFFF:
                    vmem[s_rva:e_rva] = b"\xff\x15" + struct.pack("<i", disp) + b"\x90" * (span - 6)
                    dethunked_inline += 1
                    continue
            if span >= 5 and plt_sz > 0:
                # Emit 6-byte `jmp [rip + disp]` trampoline in .idata2 PLT region
                stub_rva = plt_cur
                plt_cur += 16
                stub_disp = slot_rva - (stub_rva + 6)
                vmem[stub_rva : stub_rva + 6] = b"\xff\x25" + struct.pack("<i", stub_disp)
                rel = stub_rva - (s_rva + 5)
                vmem[s_rva:e_rva] = b"\xe8" + struct.pack("<i", rel) + b"\x90" * (span - 5)
                dethunked_via_plt += 1
                continue
            unpatched_thunks += 1

        elif tp.kind == "JMP_API":
            if span >= 6:
                disp = slot_rva - (s_rva + 6)
                if -0x80000000 <= disp <= 0x7FFFFFFF:
                    vmem[s_rva:e_rva] = b"\xff\x25" + struct.pack("<i", disp) + b"\x90" * (span - 6)
                    dethunked_inline += 1
                    continue
            if span >= 5 and plt_sz > 0:
                stub_rva = plt_cur
                plt_cur += 16
                stub_disp = slot_rva - (stub_rva + 6)
                vmem[stub_rva : stub_rva + 6] = b"\xff\x25" + struct.pack("<i", stub_disp)
                rel = stub_rva - (s_rva + 5)
                vmem[s_rva:e_rva] = b"\xe9" + struct.pack("<i", rel) + b"\x90" * (span - 5)
                dethunked_via_plt += 1
                continue
            unpatched_thunks += 1

        elif tp.kind == "MOV_REG_API" and tp.dst_reg in REG_ENC_IDX:
            ridx = REG_ENC_IDX[tp.dst_reg]
            rex = 0x48 | (0x04 if ridx >= 8 else 0)
            modrm = ((ridx & 7) << 3) | 0x05
            if span >= 7:
                disp = slot_rva - (s_rva + 7)
                if -0x80000000 <= disp <= 0x7FFFFFFF:
                    vmem[s_rva:e_rva] = bytes([rex, 0x8B, modrm]) + struct.pack("<i", disp) + b"\x90" * (span - 7)
                    dethunked_inline += 1
                    continue
            if span >= 5 and plt_sz > 0:
                # Emit `mov reg, [rip + disp]; ret` (8 bytes) in PLT region and `call stub` + NOPs
                stub_rva = plt_cur
                plt_cur += 16
                stub_disp = slot_rva - (stub_rva + 7)
                vmem[stub_rva : stub_rva + 8] = bytes([rex, 0x8B, modrm]) + struct.pack("<i", stub_disp) + b"\xc3"
                rel = stub_rva - (s_rva + 5)
                vmem[s_rva:e_rva] = b"\xe8" + struct.pack("<i", rel) + b"\x90" * (span - 5)
                dethunked_via_plt += 1
                continue
            unpatched_thunks += 1
        else:
            unpatched_thunks += 1

    # 5. Redirect any .text RIP-relative references to scattered direct IAT slots -> clean .idata2 IAT
    scatter_map: Dict[int, int] = {}
    for sl in scattered_slots:
        new_rva = clean_iat_rva_map.get((sl.dll.lower(), sl.func))
        if new_rva is not None:
            scatter_map[sl.rva] = new_rva
    redirected_direct_refs, touched_scattered = _rewrite_rip_refs(target, vmem, scatter_map)
    unredirected_scattered = len(set(scatter_map.keys()) - touched_scattered)

    # 6. Filter TLS Directory callbacks: strip VMP loader callbacks, preserve original app callbacks!
    tls_kept: List[int] = []
    tls_removed: List[int] = []
    if target.tls_dir_rva and target.tls_callbacks_array_rva:
        cb_arr = target.tls_callbacks_array_rva
        # Re-read live callback array from unpacked image
        live_cbs: List[int] = []
        off = cb_arr
        while off + 8 <= len(vmem):
            v = struct.unpack_from("<Q", vmem, off)[0]
            if v == 0:
                break
            live_cbs.append(v - target.image_base)
            off += 8
        for cb_rva in live_cbs:
            if target.is_in_vmp_section(cb_rva):
                tls_removed.append(cb_rva)
            else:
                tls_kept.append(cb_rva)
        # Write filtered callbacks back into the array (always smaller or equal in length!)
        out_off = cb_arr
        for cb_rva in tls_kept:
            struct.pack_into("<Q", vmem, out_off, target.image_base + cb_rva)
            out_off += 8
        while out_off < off:
            struct.pack_into("<Q", vmem, out_off, 0)
            out_off += 8

    # 7. Patch PE Headers & Section Table for 1:1 flat virtual mapping + appended .idata2
    e_lfanew = struct.unpack_from("<I", vmem, 0x3C)[0]
    file_hdr_off = e_lfanew + 4
    num_sec = struct.unpack_from("<H", vmem, file_hdr_off + 2)[0]
    opt_sz  = struct.unpack_from("<H", vmem, file_hdr_off + 16)[0]
    file_chars = struct.unpack_from("<H", vmem, file_hdr_off + 18)[0]
    opt_off = file_hdr_off + 20
    sec_off = opt_off + opt_sz

    first_sec_va = target.sections[0].va if target.sections else 0x1000
    needed_hdr_end = sec_off + (num_sec + 1) * 40
    if needed_hdr_end > first_sec_va:
        raise RuntimeError(f"Insufficient PE header space for .idata2 section header (need 0x{needed_hdr_end:x}, first section at 0x{first_sec_va:x})")

    # Bump SizeOfHeaders if needed so Windows loader maps the new section header
    cur_hdr_sz = struct.unpack_from("<I", vmem, opt_off + 60)[0]
    if needed_hdr_end > cur_hdr_sz:
        new_hdr_sz = min(_align_up(needed_hdr_end, 0x200), first_sec_va)
        struct.pack_into("<I", vmem, opt_off + 60, new_hdr_sz)

    # Set AddressOfEntryPoint to recovered OEP (only if non-virtualized OEP found; else keep recovered RVA for IDA)
    if trace.oep_rva is not None:
        struct.pack_into("<I", vmem, opt_off + 16, trace.oep_rva)

    # Disable ASLR (DYNAMIC_BASE=0x0040, HIGH_ENTROPY_VA=0x0020) and GUARD_CF (0x4000)
    # because VMP stripped original base relocations!
    dll_chars = struct.unpack_from("<H", vmem, opt_off + 70)[0]
    dll_chars &= ~(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | 0x0020 | 0x4000)
    struct.pack_into("<H", vmem, opt_off + 70, dll_chars)

    if not target.is_dll:
        file_chars |= IMAGE_FILE_RELOCS_STRIPPED
        struct.pack_into("<H", vmem, file_hdr_off + 18, file_chars)

    # Update NumberOfSections, SizeOfImage, CheckSum (0)
    struct.pack_into("<H", vmem, file_hdr_off + 2, num_sec + 1)
    struct.pack_into("<I", vmem, opt_off + 56, new_img_sz)
    struct.pack_into("<I", vmem, opt_off + 64, 0)

    # Data directories base @ opt_off + 112 (PE32+)
    dd_off = opt_off + 112

    # DataDirectory[1] = IMPORT
    if desc_idx > 0:
        struct.pack_into("<II", vmem, dd_off + 1 * 8, desc_off, (desc_idx + 1) * 20)
    else:
        struct.pack_into("<II", vmem, dd_off + 1 * 8, 0, 0)

    # DataDirectory[3] = EXCEPTION (.pdata): restore original .pdata if no VMP code remains!
    exc_restored = False
    if len(imp_res.unresolved_vmp_refs) == 0 and not oep_is_virtualized:
        for s in target.orig_sections:
            if s.name.lower() == ".pdata" and s.vsize >= 12:
                if any(b != 0 for b in vmem[s.va : s.va + min(s.vsize, 0x100)]):
                    struct.pack_into("<II", vmem, dd_off + 3 * 8, s.va, s.vsize)
                    exc_restored = True
                    break

    # DataDirectory[4] = SECURITY (strip invalid Authenticode signature)
    struct.pack_into("<II", vmem, dd_off + 4 * 8, 0, 0)

    # DataDirectory[5] = BASERELOC (strip VMP-only reloc table!)
    struct.pack_into("<II", vmem, dd_off + 5 * 8, 0, 0)

    # DataDirectory[11] = BOUND_IMPORT (clear)
    struct.pack_into("<II", vmem, dd_off + 11 * 8, 0, 0)

    # DataDirectory[12] = IAT
    if iat_cur > iat_off:
        struct.pack_into("<II", vmem, dd_off + 12 * 8, iat_off, iat_cur - iat_off)
    elif inplace_runs:
        lo_iat = min(r[0].rva for _, r in inplace_runs)
        hi_iat = max(r[-1].rva + 16 for _, r in inplace_runs)
        struct.pack_into("<II", vmem, dd_off + 12 * 8, lo_iat, hi_iat - lo_iat)
    else:
        struct.pack_into("<II", vmem, dd_off + 12 * 8, 0, 0)

    # Update all existing section headers to 1:1 virtual-to-raw mapping
    for i in range(num_sec):
        s_hdr = sec_off + i * 40
        vsize, vaddr, _rsize, _rptr, _relp, _lnp, _nrel, _nln, chars = struct.unpack_from("<IIIIIIHHI", vmem, s_hdr + 8)
        next_va = struct.unpack_from("<I", vmem, sec_off + (i + 1) * 40 + 12)[0] if (i + 1 < num_sec) else idata_rva
        new_rsize = max(next_va - vaddr, 0)
        new_vsize = max(vsize, new_rsize)
        # Clear IMAGE_SCN_CNT_UNINITIALIZED_DATA if we populated raw bytes, ensure readable
        chars = (chars & ~0x00000080) | 0x40000000
        if new_rsize > 0 and not (chars & 0x00000060):
            chars |= 0x00000040
        struct.pack_into("<IIIIIIHHI", vmem, s_hdr + 8, new_vsize, vaddr, new_rsize, vaddr, 0, 0, 0, 0, chars)

    # Append .idata2 section header (RW, plus EXEC if PLT trampolines were emitted!)
    s_new = sec_off + num_sec * 40
    vmem[s_new : s_new + 8] = b".idata2\x00"
    idata_chars = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
    if dethunked_via_plt > 0:
        idata_chars |= 0x20000020  # CODE | EXECUTE
    struct.pack_into("<IIIIIIHHI", vmem, s_new + 8, idata_sz, idata_rva, idata_sz, idata_rva, 0, 0, 0, 0, idata_chars)

    with open(output_path, "wb") as f:
        f.write(vmem)

    # Verify rebuilt PE parses cleanly via pefile
    pe_ok = False
    pe_err = None
    imp_dlls = 0
    imp_funcs = 0
    try:
        chk = pefile.PE(output_path, fast_load=True)
        chk.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        if hasattr(chk, "DIRECTORY_ENTRY_IMPORT"):
            imp_dlls = len(chk.DIRECTORY_ENTRY_IMPORT)
            imp_funcs = sum(len(e.imports) for e in chk.DIRECTORY_ENTRY_IMPORT)
        pe_ok = True
    except Exception as e:
        pe_err = str(e)

    return RebuildSummary(
        output_path=output_path,
        output_size=len(vmem),
        import_dll_count=imp_dlls,
        import_func_count=imp_funcs,
        inplace_iat_runs=len(inplace_runs),
        dethunked_inline=dethunked_inline,
        dethunked_via_plt=dethunked_via_plt,
        redirected_direct_refs=redirected_direct_refs,
        unpatched_thunks=unpatched_thunks,
        unredirected_scattered_iat=unredirected_scattered,
        tls_callbacks_kept=tls_kept,
        tls_callbacks_removed=tls_removed,
        exception_dir_restored_to_orig_pdata=exc_restored,
        pefile_verified=pe_ok,
        pefile_error=pe_err,
    )
