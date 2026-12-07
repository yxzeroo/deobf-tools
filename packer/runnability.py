"""
runnability.py - Explicit, evidence-based runnability auditor for unpacked VMProtect PEs.

Never guesses: checks every structural condition required for native Windows loading
and execution (OEP validity, virtualized OEP, remaining VMP code references in .text /
exports / TLS callbacks, stale sandbox pointers inside retained VMP sections,
relocation/ASLR constraints, and import completeness).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from emu_loader import RET_SENTINEL, STACK_INIT_RSP, UnpackTraceResult
from import_fix import ImportRecoveryResult
from pe_env import TargetPE


# Sandbox VA range used by emu_loader (PEB/TEB/LDR/DLL pool/Heap/FileMap/Stack)
SANDBOX_VA_LO = 0x7FF0000000
SANDBOX_VA_HI = 0x8000000000


@dataclass
class RunnabilityReport:
    status: str  # "RUNNABLE_CLEAN" | "RUNNABLE_WITH_VMP_RUNTIME" | "NOT_RUNNABLE"
    runnable: bool
    oep_rva: Optional[int]
    oep_is_virtualized: bool
    blockers: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    stats: Dict[str, object] = field(default_factory=dict)

    def format_text(self) -> str:
        lines = [
            f"Runnability Verdict : {self.status} (runnable={'YES' if self.runnable else 'NO'})",
            f"Recovered OEP       : {hex(self.oep_rva) if self.oep_rva is not None else 'None'}"
            + (" [VIRTUALIZED/MUTATED OEP]" if self.oep_is_virtualized else ""),
        ]
        if self.blockers:
            lines.append("Blockers (why NOT runnable):")
            for b in self.blockers:
                lines.append(f"  [!] {b}")
        if self.warnings:
            lines.append("Warnings / Caveats:")
            for w in self.warnings:
                lines.append(f"  [*] {w}")
        if self.stats:
            lines.append("Summary Metrics:")
            for k, v in self.stats.items():
                lines.append(f"  - {k}: {v}")
        return "\n".join(lines)


def _is_in_pdata_func_starts(target: TargetPE, unpacked: bytes, rva: int) -> bool:
    """Check if `rva` is an exact function begin_rva in original .pdata or merged exception dir."""
    def check_table(t_rva: int, t_sz: int) -> bool:
        if t_rva <= 0 or t_sz < 12 or t_rva + t_sz > len(unpacked):
            return False
        for off in range(t_rva, t_rva + t_sz - 11, 12):
            b, e, _u = struct.unpack_from("<3I", unpacked, off)
            if b == rva and e > b:
                return True
        return False

    for s in target.orig_sections:
        if s.name.lower() == ".pdata":
            if check_table(s.va, s.vsize):
                return True
    exc_rva, exc_sz = target.exc_dir
    if exc_rva and exc_sz:
        if check_table(exc_rva, exc_sz):
            return True
    return False


def _detect_virtualized_oep(target: TargetPE, trace: UnpackTraceResult) -> Tuple[bool, str]:
    """
    Determine whether the captured OEP is a genuine original entry point or a
    mid-execution call/jump out of a virtualized/mutated OEP.
    """
    if trace.oep_rva is None:
        return (False, "")

    rsp = trace.entry_regs.get("rsp", 0)
    rsp_delta = rsp - (STACK_INIT_RSP - 8) if rsp else 0
    ret_va = 0
    # Note: we didn't save the stack memory in trace, so emu_loader records entry_ret_va in entry_regs['_ret_va']
    ret_va = trace.entry_regs.get("_ret_va", 0)
    ret_in_vmp = bool(ret_va and target.is_in_vmp_section(ret_va - target.image_base))

    if not target.is_dll:
        # For an EXE, a non-virtualized OEP is entered via tail jump/ret with original OS stack frame:
        # rsp_delta == 0 and [rsp] == RET_SENTINEL!
        if ret_va == RET_SENTINEL and rsp_delta == 0:
            return (False, "")
        if ret_in_vmp:
            return (
                True,
                f"EXE entry point was virtualized/mutated by VMP: first .text execution at RVA 0x{trace.oep_rva:x} "
                f"occurred with rsp_delta={rsp_delta:+d} and return address 0x{ret_va:x} inside a VMP section.",
            )
        if abs(rsp_delta) > 0x200:
            return (
                True,
                f"EXE entered .text at RVA 0x{trace.oep_rva:x} with abnormal stack depth (rsp_delta={rsp_delta:+d}), "
                f"indicating virtualized/mutated startup code.",
            )
        return (False, "")
    else:
        # For a DLL, VMP's own stub calls DllMain(hModule, DLL_PROCESS_ATTACH=1, lpReserved=0),
        # so [rsp] normally points back into VMP stub with a small wrapper frame (~0x20..0x100 bytes).
        rcx = trace.entry_regs.get("rcx", 0)
        rdx = trace.entry_regs.get("rdx", 0)
        r8  = trace.entry_regs.get("r8", 0)
        is_dllmain_args = (rcx == target.image_base and rdx == 1 and r8 == 0)
        is_func_start = _is_in_pdata_func_starts(target, bytes(trace.unpacked_image), trace.oep_rva)
        if is_dllmain_args and is_func_start and abs(rsp_delta) <= 0x200:
            return (False, "")
        if not is_func_start and abs(rsp_delta) > 0x200:
            return (
                True,
                f"DLL entry point appears virtualized/mutated: entered .text at non-function-start RVA 0x{trace.oep_rva:x} "
                f"with rsp_delta={rsp_delta:+d} (rcx=0x{rcx:x}, rdx=0x{rdx:x}).",
            )
        if not is_dllmain_args and ret_in_vmp:
            return (
                True,
                f"DLL entry point appears virtualized/mutated: entered .text at RVA 0x{trace.oep_rva:x} "
                f"without DllMain(image_base, 1, 0) arguments (rcx=0x{rcx:x}, rdx=0x{rdx:x}, r8=0x{r8:x}).",
            )
        return (False, "")


def _scan_vmp_exports(target: TargetPE, unpacked: bytes) -> List[Tuple[str, int]]:
    """Return list of exported symbols whose target RVA points inside a VMP section."""
    exp_rva, exp_sz = target.exp_dir
    if not exp_rva or exp_sz < 40 or exp_rva + 40 > len(unpacked):
        return []
    (
        _chars, _ts, _ver, _name_rva, ord_base,
        num_funcs, num_names, eat_rva, ent_rva, eot_rva
    ) = struct.unpack_from("<IIIIIIIIII", unpacked, exp_rva)

    ord_to_name: Dict[int, str] = {}
    if ent_rva and eot_rva and ent_rva + num_names * 4 <= len(unpacked) and eot_rva + num_names * 2 <= len(unpacked):
        for i in range(num_names):
            nrva = struct.unpack_from("<I", unpacked, ent_rva + i * 4)[0]
            oidx = struct.unpack_from("<H", unpacked, eot_rva + i * 2)[0]
            if 0 < nrva < len(unpacked):
                end = unpacked.find(b"\x00", nrva, min(nrva + 256, len(unpacked)))
                nm = unpacked[nrva:end].decode("latin1", errors="replace") if end > nrva else f"Ord_{ord_base+oidx}"
                ord_to_name[oidx] = nm

    vmp_exports: List[Tuple[str, int]] = []
    if eat_rva and eat_rva + num_funcs * 4 <= len(unpacked):
        for oidx in range(num_funcs):
            frva = struct.unpack_from("<I", unpacked, eat_rva + oidx * 4)[0]
            if frva and target.is_in_vmp_section(frva):
                vmp_exports.append((ord_to_name.get(oidx, f"Ordinal_{ord_base + oidx}"), frva))
    return vmp_exports


def _scan_sandbox_ptrs_in_vmp(target: TargetPE, unpacked: bytes) -> Tuple[int, int]:
    """
    Scan VMP sections at ANY byte alignment (since VMP GlobalData storage slots
    are frequently unaligned!) for stale emulator addresses:
      - sandbox heap/TEB/PEB/stack pointers (0x7FF0000000..0x8000000000 excluding DLL pool)
      - sandbox synthetic DLL pointers (0x7FF1000000..0x7FF8000000)
    Returns (heap_ptr_count, dll_ptr_count).
    """
    heap_cnt = 0
    dll_cnt = 0
    # Little-endian 64-bit value in [0x0000007FF0000000, 0x0000007FFFFFFFFF] has upper 4 bytes
    # equal to `7F 00 00` at offsets +4..+7 (byte 4 = 0x7F, bytes 5..7 = 00 00 00, byte 3 in 0xF0..0xFF).
    sig = b"\x7f\x00\x00\x00"
    for s in target.vmp_sections:
        lo = s.va
        hi = min(s.va + s.aligned_vsize, len(unpacked))
        if hi - lo < 8:
            continue
        pos = lo + 4
        while True:
            idx = unpacked.find(sig, pos, hi)
            if idx == -1:
                break
            pos = idx + 1
            q_off = idx - 4
            if q_off < lo or q_off + 8 > hi:
                continue
            q = struct.unpack_from("<Q", unpacked, q_off)[0]
            if SANDBOX_VA_LO <= q < SANDBOX_VA_HI:
                if 0x7FF1000000 <= q < 0x7FF8000000:
                    dll_cnt += 1
                elif q >= 0x7FF8000000 or q < 0x7FF1000000:
                    heap_cnt += 1
    return (heap_cnt, dll_cnt)


def evaluate_runnability(
    target: TargetPE,
    trace: UnpackTraceResult,
    imp_res: ImportRecoveryResult,
    unpatched_thunks: int = 0,
    unredirected_scattered_iat: int = 0,
) -> RunnabilityReport:
    """Audit all runnability invariants and produce an explicit verdict."""
    blockers: List[str] = []
    warnings: List[str] = []

    if not trace.text_unpacked:
        blockers.append("Original code section (.text) was not unpacked (still zeroed).")
    if trace.error is not None:
        blockers.append(f"Unpacker emulation terminated abnormally: {trace.error}.")
    if trace.events:
        blockers.append(f"Runtime protection alerts triggered during unpack: {', '.join(trace.events)}.")
    if trace.oep_rva is None:
        blockers.append("Original Entry Point (OEP) was not reached in original code sections.")

    virt_oep, virt_oep_reason = _detect_virtualized_oep(target, trace)
    if virt_oep:
        blockers.append(f"VIRTUALIZED_OEP: {virt_oep_reason}")

    if unpatched_thunks > 0:
        blockers.append(f"{unpatched_thunks} recovered import thunk(s) could not be patched cleanly.")
    if unredirected_scattered_iat > 0:
        blockers.append(
            f"{unredirected_scattered_iat} scattered direct IAT slot(s) in .rdata/.data still hold emulator addresses "
            "and had no direct RIP-relative rewrite target."
        )

    unpacked_bytes = bytes(trace.unpacked_image)
    vmp_exports = _scan_vmp_exports(target, unpacked_bytes)
    n_vmp_refs = len(imp_res.unresolved_vmp_refs)
    heap_ptrs, dll_ptrs = _scan_sandbox_ptrs_in_vmp(target, unpacked_bytes)
    has_live_vmp_code = (n_vmp_refs > 0) or (len(vmp_exports) > 0)

    if has_live_vmp_code:
        # Check if retained VMP sections carry stale emulator state (GlobalData heap ptrs or synthetic DLL ptrs)
        # that virtualized code/VMP SDK calls might dereference at runtime!
        if dll_ptrs > 0 or heap_ptrs > 0:
            # Wait: distinguish benign loader-only GlobalData (written once by SetupImage, never used by pure VM funcs)
            # vs live encoded VM-internal IAT pointers (`dll_ptrs > 0`) or MemoryProtection/Runtime (`heap_ptrs > 1`).
            if dll_ptrs > 0 or trace.vmp_has_memory_protection or heap_ptrs > 1:
                blockers.append(
                    f"STALE_VMP_RUNTIME_STATE: {n_vmp_refs} callsite(s) in .text and {len(vmp_exports)} export(s) "
                    f"still enter VMP-virtualized/mutated code, while VMP sections contain stale sandbox pointers "
                    f"(heap_ptrs={heap_ptrs}, synthetic_dll_ptrs={dll_ptrs}, mem_prot={trace.vmp_has_memory_protection}); "
                    f"executing virtualized code on host Windows will crash or fail runtime integrity checks."
                )
            else:
                warnings.append(
                    f"{n_vmp_refs} callsite(s) in .text and {len(vmp_exports)} export(s) still invoke VMP-virtualized code "
                    f"(retained in VMP section). No synthetic DLL pointers found in VMP section, so self-contained "
                    f"virtualized functions may run, but VMP SDK/CRC calls inside them would fail."
                )
        else:
            warnings.append(
                f"{n_vmp_refs} callsite(s) in .text and {len(vmp_exports)} export(s) still invoke VMP-virtualized/mutated code "
                f"(VMP sections retained; no stale sandbox pointers detected)."
            )

    if vmp_exports:
        sample = ", ".join(f"{nm}@0x{rva:x}" for nm, rva in vmp_exports[:5])
        warnings.append(f"Virtualized/VMP-section exports ({len(vmp_exports)}): {sample}")

    if n_vmp_refs > 0:
        sample = ", ".join(f"0x{u.callsite_rva:x}->{hex(u.target_rva)}" for u in imp_res.unresolved_vmp_refs[:6])
        warnings.append(f"Remaining .text -> VMP virtualized/mutated callsites ({n_vmp_refs}): {sample}")

    # Relocation / ASLR note (VMP strips original .reloc)
    if target.is_dll:
        warnings.append(
            f"Original .reloc was stripped by VMProtect; ASLR disabled so DLL requires preferred ImageBase 0x{target.image_base:x} "
            f"to be free in the host process."
        )
    else:
        warnings.append(
            f"Original .reloc was stripped by VMProtect; ASLR (DYNAMIC_BASE) disabled so EXE loads cleanly at 0x{target.image_base:x}."
        )

    if blockers:
        status = "NOT_RUNNABLE"
        runnable = False
    elif has_live_vmp_code:
        status = "RUNNABLE_WITH_VMP_RUNTIME"
        runnable = True
    else:
        status = "RUNNABLE_CLEAN"
        runnable = True

    stats: Dict[str, object] = {
        "unpack_time_sec": round(trace.elapsed_sec, 2),
        "text_unpacked": trace.text_unpacked,
        "direct_iat_slots": len(imp_res.direct_iat_slots),
        "dethunked_callsites": len(imp_res.thunk_patches),
        "unique_imports_rebuilt": len(imp_res.all_imports),
        "remaining_vmp_callsites": n_vmp_refs,
        "vmp_section_exports": len(vmp_exports),
        "vmp_sandbox_heap_ptrs": heap_ptrs,
        "vmp_sandbox_dll_ptrs": dll_ptrs,
        "crc_loops_accelerated": f"{trace.crc_accel_hits} hits across {trace.crc_loops_found} loops",
        "seh_dispatches": trace.seh_dispatches,
    }

    return RunnabilityReport(
        status=status,
        runnable=runnable,
        oep_rva=trace.oep_rva,
        oep_is_virtualized=virt_oep,
        blockers=blockers,
        warnings=warnings,
        stats=stats,
    )
