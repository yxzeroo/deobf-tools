"""
import_fix.py - Universal VMProtect 3.6-3.10.1 Import & Thunk Recovery Engine.

Recovers both:
  1. Direct IAT slots inside original data sections (.rdata / .data) pointing to
     synthetic DLL export stub VAs.
  2. Protected VMP import thunks called/jumped from original executable sections (.text):
       - CALL_API   (`call [rip+disp]`  -> `call vmp_stub; junk` or `push reg; call vmp_stub`)
       - JMP_API    (`jmp  [rip+disp]`  -> `jmp vmp_stub` or `call vmp_stub; junk` or `push reg; call vmp_stub`)
       - MOV_REG_API(`mov reg, [rip+d]` -> `call vmp_stub; junk` or `push reg; call vmp_stub`)
     using a fast, safe Unicorn micro-emulator (zero host execution).
  3. Any call/jmp from original .text into VMP sections that does NOT resolve to a
     Win32 API is classified as a virtualized/mutated user code entry (reported for
     runnability analysis).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import capstone
from capstone import x86 as cs_x86
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_READ,
    Uc,
    UcError,
)
from unicorn.x86_const import (
    UC_X86_REG_CR4,
    UC_X86_REG_EFLAGS,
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
)

from pe_env import TargetPE


MICRO_STACK_BASE = 0x7FFE100000
MICRO_STACK_SIZE = 0x00020000
MICRO_INIT_RSP   = MICRO_STACK_BASE + MICRO_STACK_SIZE - 0x2000
CALLER_SENTINEL  = 0x0000CAFE0000BEEF

GPRS = [
    ("rax", UC_X86_REG_RAX), ("rcx", UC_X86_REG_RCX), ("rdx", UC_X86_REG_RDX), ("rbx", UC_X86_REG_RBX),
    ("rbp", UC_X86_REG_RBP), ("rsi", UC_X86_REG_RSI), ("rdi", UC_X86_REG_RDI),
    ("r8",  UC_X86_REG_R8),  ("r9",  UC_X86_REG_R9),  ("r10", UC_X86_REG_R10), ("r11", UC_X86_REG_R11),
    ("r12", UC_X86_REG_R12), ("r13", UC_X86_REG_R13), ("r14", UC_X86_REG_R14), ("r15", UC_X86_REG_R15),
]

REG_ENC_IDX = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8":  8, "r9":  9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
}

# Sentinel initial register values (distinct, non-canonical-ish safe values outside image/DLL ranges)
SENTINEL_VALS = {nm: 0x0000133700001000 + i * 0x111 for i, (nm, _) in enumerate(GPRS)}


@dataclass
class ThunkPatch:
    start_rva: int
    end_rva: int
    kind: str            # "CALL_API", "JMP_API", "MOV_REG_API"
    dll: str
    func: str
    ordinal: int
    dst_reg: Optional[str] = None  # for MOV_REG_API
    vmp_target_rva: int = 0

    @property
    def span(self) -> int:
        return self.end_rva - self.start_rva


@dataclass
class DirectIatSlot:
    rva: int
    dll: str
    func: str
    ordinal: int


@dataclass
class UnresolvedVmpRef:
    callsite_rva: int
    mnemonic: str
    target_rva: int
    reason: str


@dataclass
class ImportRecoveryResult:
    direct_iat_slots: List[DirectIatSlot] = field(default_factory=list)
    thunk_patches: List[ThunkPatch] = field(default_factory=list)
    unresolved_vmp_refs: List[UnresolvedVmpRef] = field(default_factory=list)
    # All unique (dll_lower, func_name) -> (dll_display, func_name, ordinal)
    all_imports: Dict[Tuple[str, str], Tuple[str, str, int]] = field(default_factory=dict)


def _is_push_r64(ins: capstone.CsInsn) -> Optional[str]:
    """Return 64-bit register name if `ins` is a 1B or 2B `push r64` (including REX.W `48 5x`, excluding rsp)."""
    if ins.mnemonic != "push" or len(ins.operands) != 1:
        return None
    op = ins.operands[0]
    if op.type != cs_x86.X86_OP_REG:
        return None
    b = ins.bytes
    low_regs = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
    hi_regs  = ("r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15")
    if len(b) == 1 and 0x50 <= b[0] <= 0x57 and b[0] != 0x54:
        return low_regs[b[0] - 0x50]
    if len(b) == 2 and (0x40 <= b[0] <= 0x4F) and (0x50 <= b[1] <= 0x57):
        if b[0] & 0x01:  # REX.B = 1 -> r8..r15
            return hi_regs[b[1] - 0x50]
        if b[1] != 0x54:  # REX.B = 0 (e.g. 0x48 REX.W push r64) -> rax..rdi
            return low_regs[b[1] - 0x50]
    return None


class _ThunkMicroEmu:
    """Fast reusable Unicorn micro-emulator for classifying VMP import thunks."""

    def __init__(
        self,
        target: TargetPE,
        unpacked_image: bytes,
        export_va_map: Dict[int, Tuple[str, str, int]],
    ) -> None:
        self.target = target
        self.img_base = target.image_base
        self.export_va_map = export_va_map

        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.mu.mem_map(target.image_base, target.size_of_image, UC_PROT_ALL)
        self.mu.mem_write(target.image_base, unpacked_image)
        self.mu.mem_map(MICRO_STACK_BASE, MICRO_STACK_SIZE, UC_PROT_ALL)
        self.mu.reg_write(UC_X86_REG_CR4, self.mu.reg_read(UC_X86_REG_CR4) | 0x600)

        # Hook unmapped fetch -> catches jumps/rets directly into synthetic DLL export VAs with zero overhead!
        self.mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_fetch_unmapped)
        self.mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, self._on_rw_unmapped)

        # Hook code execution in original executable sections to catch MOV_REG_API returns back to .text!
        for s in target.orig_sections:
            if s.characteristics & 0x20000000:
                self.mu.hook_add(
                    UC_HOOK_CODE,
                    self._on_text_code,
                    begin=target.image_base + s.va,
                    end=target.image_base + s.va + s.aligned_vsize - 1,
                )

        self._hit_api_va: Optional[int] = None
        self._returned_text_va: Optional[int] = None
        self._start_va: int = 0
        self._call_va: int = 0
        self._left_text: bool = False
        self._bad_mem: bool = False

    def _on_fetch_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, user_data) -> bool:
        if address in self.export_va_map:
            self._hit_api_va = address
            uc.emu_stop()
            return False
        self._bad_mem = True
        uc.emu_stop()
        return False

    def _on_rw_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, user_data) -> bool:
        self._bad_mem = True
        uc.emu_stop()
        return False

    def _on_text_code(self, uc: Uc, address: int, size: int, user_data) -> None:
        # Allow the initial 1-2 callsite instructions (`push reg` + `call vmp` or `call vmp`/`jmp vmp`)
        if not self._left_text:
            if address in (self._start_va, self._call_va):
                return
            self._left_text = True
        # IMPORTANT: VMP 3.8-3.10.1 import thunks may bounce through dead `ret` (0xC3) bytes
        # or dead virtualized-function bodies inside `.text` as ROP/trampoline gadgets on their
        # way to the real API! Only stop when returning into the caller's immediate continuation
        # window [call_va + call_size, call_va + call_size + 4] (which indicates a `MOV_REG_API` thunk).
        if self._call_va + self._call_size <= address <= self._call_va + self._call_size + 4:
            self._returned_text_va = address
            uc.emu_stop()

    def probe(self, start_rva: int, call_rva: int, call_size: int = 5, max_insns: int = 2500) -> Tuple[str, object]:
        """
        Micro-emulate from `start_rva` (which equals `call_rva`, or `push_rva` right before `call_rva`).
        Returns:
          ('API', (api_info, rsp_delta, ret_on_stack, changed_regs))
          ('TEXT_RET', (ret_rva, rsp_delta, changed_regs))
          ('NONE', reason)
        """
        self._hit_api_va = None
        self._returned_text_va = None
        self._start_va = self.img_base + start_rva
        self._call_va = self.img_base + call_rva
        self._call_size = call_size
        self._left_text = False
        self._bad_mem = False

        # Reset stack window and registers
        self.mu.mem_write(MICRO_INIT_RSP - 0x400, b"\x00" * 0x480)
        self.mu.mem_write(MICRO_INIT_RSP, struct.pack("<Q", CALLER_SENTINEL))
        for nm, rid in GPRS:
            self.mu.reg_write(rid, SENTINEL_VALS[nm])
        self.mu.reg_write(UC_X86_REG_RSP, MICRO_INIT_RSP)
        self.mu.reg_write(UC_X86_REG_EFLAGS, 0x202)

        try:
            self.mu.emu_start(self._start_va, 0, count=max_insns)
        except UcError:
            pass

        rsp_now = self.mu.reg_read(UC_X86_REG_RSP)
        rsp_delta = rsp_now - MICRO_INIT_RSP
        changed = {}
        for nm, rid in GPRS:
            v = self.mu.reg_read(rid)
            if v != SENTINEL_VALS[nm]:
                changed[nm] = v

        if self._hit_api_va is not None:
            ret_on_stack = 0
            if MICRO_STACK_BASE <= rsp_now <= MICRO_STACK_BASE + MICRO_STACK_SIZE - 8:
                ret_on_stack = struct.unpack("<Q", self.mu.mem_read(rsp_now, 8))[0]
            return ("API", (self.export_va_map[self._hit_api_va], rsp_delta, ret_on_stack, changed))

        if self._returned_text_va is not None:
            return ("TEXT_RET", (self._returned_text_va - self.img_base, rsp_delta, changed))

        if self._bad_mem:
            return ("NONE", "unmapped_access")
        return ("NONE", "vm_or_complex_code")


def _classify_callsite(
    micro: _ThunkMicroEmu,
    img_base: int,
    call_rva: int,
    call_size: int,
    mnemonic: str,
    target_rva: int,
    prev_push: Optional[Tuple[int, str]],
) -> Optional[ThunkPatch]:
    """
    Classify a single `call`/`jmp` (5-byte `E8`/`E9` or 6-byte REX-prefixed `48 E8`/`48 E9`)
    targeting a VMP section.
    Tries both `(push_rva, call_rva)` (if immediately preceded by `push r64`) and `(call_rva, call_rva)`.
    """
    def try_start(start_rva: int, pushed_reg: Optional[str]) -> Optional[ThunkPatch]:
        kind, payload = micro.probe(start_rva, call_rva, call_size=call_size)
        if kind == "API":
            api_info, rsp_delta, ret_on_stack, changed = payload
            dll, func, ord_v = api_info
            if pushed_reg and pushed_reg in changed:
                return None
            if len(changed) > 0:
                return None
            if rsp_delta == -8:
                # CALL_API: return address pushed on stack must be in [call_rva + call_size, call_rva + call_size + 4]
                ret_rva = ret_on_stack - img_base
                if call_rva + call_size <= ret_rva <= call_rva + call_size + 4:
                    return ThunkPatch(start_rva, ret_rva, "CALL_API", dll, func, ord_v, None, target_rva)
            elif rsp_delta == 0 and ret_on_stack == CALLER_SENTINEL:
                # JMP_API (tail jump or PLT stub): original caller return address still at [rsp].
                # Original instruction lengths:
                #   - `push reg; call stub` (1B+5B or 2B+5B) -> exact span is start_rva .. call_rva + call_size
                #   - `call stub; <1B junk>` (replacing 6B `FF 25 ...`) -> span is call_rva .. call_rva + 6
                #   - `48 call stub; <1B junk>` (replacing 7B `48 FF 25 ...`) -> span is call_rva .. call_rva + 7
                #   - `jmp stub` (5B) -> span is call_rva .. call_rva + call_size
                end_rva = call_rva + call_size
                if mnemonic == "call" and pushed_reg is None:
                    end_rva = call_rva + call_size + 1
                return ThunkPatch(start_rva, end_rva, "JMP_API", dll, func, ord_v, None, target_rva)

        elif kind == "TEXT_RET":
            ret_rva, rsp_delta, changed = payload
            if rsp_delta == 0 and (call_rva + call_size <= ret_rva <= call_rva + call_size + 4) and len(changed) == 1:
                dst_reg, val = next(iter(changed.items()))
                if val in micro.export_va_map:
                    dll, func, ord_v = micro.export_va_map[val]
                    return ThunkPatch(start_rva, ret_rva, "MOV_REG_API", dll, func, ord_v, dst_reg, target_rva)
        return None

    # Only try preceding `push r64` when the call itself has NO REX prefix (5-byte `E8`)
    if call_size == 5 and mnemonic == "call":
        if prev_push is not None:
            push_rva, pushed_reg = prev_push
            res = try_start(push_rva, pushed_reg)
            if res is not None:
                return res

        for delta in (2, 1):
            p_rva = call_rva - delta
            if p_rva < 0:
                continue
            b = bytes(micro.mu.mem_read(img_base + p_rva, delta))
            low_regs = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
            hi_regs  = ("r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15")
            reg_nm = None
            if delta == 2 and (0x40 <= b[0] <= 0x4F) and (0x50 <= b[1] <= 0x57):
                reg_nm = hi_regs[b[1] - 0x50] if (b[0] & 1) else (low_regs[b[1] - 0x50] if b[1] != 0x54 else None)
            elif delta == 1 and (0x50 <= b[0] <= 0x57) and b[0] != 0x54:
                reg_nm = low_regs[b[0] - 0x50]
            if reg_nm is not None and (prev_push is None or prev_push[0] != p_rva):
                res = try_start(p_rva, reg_nm)
                if res is not None:
                    return res

    # Otherwise test starting directly at `call_rva` / `jmp_rva` (handles `E8`, `E9`, `48 E8`, `48 E9`)
    return try_start(call_rva, None)


def _extract_pdata_functions(target: TargetPE, unpacked: bytes) -> List[Tuple[int, int]]:
    """Extract all (begin_rva, end_rva) function ranges in original executable sections from unpacked .pdata."""
    ranges: List[Tuple[int, int]] = []
    seen = set()

    def parse_table(rva: int, sz: int) -> None:
        if rva <= 0 or sz < 12 or rva + sz > len(unpacked):
            return
        for off in range(rva, rva + sz - 11, 12):
            b, e, _u = struct.unpack_from("<3I", unpacked, off)
            if b == 0 and e == 0:
                continue
            if b < e and target.is_in_orig_code_section(b) and e <= target.orig_section_end_rva:
                if (b, e) not in seen:
                    seen.add((b, e))
                    ranges.append((b, e))

    # 1. Check original .pdata section(s)
    for s in target.orig_sections:
        if s.name.lower() == ".pdata":
            parse_table(s.va, s.vsize)

    # 2. Also check active PE Exception Directory (VMP merges original .pdata into its own exception table!)
    exc_rva, exc_sz = target.exc_dir
    if exc_rva and exc_sz:
        parse_table(exc_rva, exc_sz)

    ranges.sort()
    return ranges


def recover_imports_and_thunks(
    target: TargetPE,
    unpacked_image: bytes,
    export_va_map: Dict[int, Tuple[str, str, int]],
    oep_rva: Optional[int] = None,
) -> ImportRecoveryResult:
    """
    Scan the unpacked image for:
      - Direct IAT slots in original data sections
      - Protected VMP import thunks in original executable sections (.text)
      - Remaining unresolved VMP code references (virtualized/mutated functions)
    """
    res = ImportRecoveryResult()

    def record_imp(dll: str, func: str, ord_v: int) -> None:
        k = (dll.lower(), func)
        if k not in res.all_imports:
            res.all_imports[k] = (dll, func, ord_v)

    # 1. Scan original non-executable sections (.rdata, .data, etc.) for direct IAT slots
    for s in target.orig_sections:
        if s.characteristics & 0x20000000:
            continue
        sec_end = min(s.va + s.aligned_vsize, len(unpacked_image))
        for off in range(s.va, sec_end - 7, 8):
            q = struct.unpack_from("<Q", unpacked_image, off)[0]
            if q in export_va_map:
                dll, func, ord_v = export_va_map[q]
                res.direct_iat_slots.append(DirectIatSlot(off, dll, func, ord_v))
                record_imp(dll, func, ord_v)

    # 2. Scan original executable sections (.text) for calls/jumps into VMP sections
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    micro = _ThunkMicroEmu(target, unpacked_image, export_va_map)

    pdata_funcs = _extract_pdata_functions(target, unpacked_image)
    patched_starts: Set[int] = set()
    unresolved_sites: Set[int] = set()
    covered_ranges: List[Tuple[int, int]] = []

    def scan_code_range(rva_start: int, rva_end: int) -> None:
        cur = rva_start
        prev_push: Optional[Tuple[int, str]] = None
        while cur < rva_end:
            if cur in patched_starts or cur in unresolved_sites:
                break
            chunk = unpacked_image[cur : min(cur + 16, rva_end)]
            if not chunk:
                break
            dec = list(md.disasm(chunk, target.image_base + cur, count=1))
            if not dec:
                cur += 1
                prev_push = None
                continue
            ins = dec[0]
            mn = ins.mnemonic

            # Check for direct `call rel32` (`E8` or REX+`E8`) or `jmp rel32` (`E9` or REX+`E9`) targeting a VMP section!
            if (
                mn in ("call", "jmp")
                and len(ins.operands) == 1
                and ins.operands[0].type == cs_x86.X86_OP_IMM
                and ins.size in (5, 6)
                and ins.bytes[-5] in (0xE8, 0xE9)
            ):
                tgt_rva = ins.operands[0].imm - target.image_base
                if target.is_in_vmp_section(tgt_rva):
                    patch = _classify_callsite(micro, target.image_base, cur, ins.size, mn, tgt_rva, prev_push)
                    if patch is not None:
                        if patch.start_rva not in patched_starts:
                            patched_starts.add(patch.start_rva)
                            res.thunk_patches.append(patch)
                            record_imp(patch.dll, patch.func, patch.ordinal)
                        # Advance cleanly past any VMP junk bytes so disassembly stays in sync!
                        cur = max(patch.end_rva, cur + ins.size)
                        prev_push = None
                        continue
                    else:
                        if cur not in unresolved_sites:
                            unresolved_sites.add(cur)
                            res.unresolved_vmp_refs.append(
                                UnresolvedVmpRef(cur, mn, tgt_rva, "virtualized_or_mutated_vmp_code")
                            )
                        cur += ins.size
                        prev_push = None
                        continue

            pr = _is_push_r64(ins)
            if pr is not None:
                prev_push = (cur, pr)
            else:
                prev_push = None
            cur += ins.size

    # Pass A: scan every .pdata function accurately
    for b, e in pdata_funcs:
        scan_code_range(b, e)
        covered_ranges.append((b, e))

    # Build quick coverage intervals to find leaf functions and tail PLT stubs not in .pdata
    covered_ranges.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in covered_ranges:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))

    # Pass B: scan uncovered gaps inside original executable sections (e.g. leaf functions, tail PLT stubs)
    for s in target.orig_sections:
        if not (s.characteristics & 0x20000000):
            continue
        sec_lo = s.va
        sec_hi = min(s.va + (s.vsize or s.aligned_vsize), len(unpacked_image))
        # Compute uncovered sub-intervals inside [sec_lo, sec_hi)
        cursor = sec_lo
        gaps: List[Tuple[int, int]] = []
        for lo, hi in merged:
            if hi <= sec_lo or lo >= sec_hi:
                continue
            if lo > cursor:
                gaps.append((cursor, min(lo, sec_hi)))
            cursor = max(cursor, hi)
        if cursor < sec_hi:
            gaps.append((cursor, sec_hi))

        for g_lo, g_hi in gaps:
            # Skip pure zero / 0xCC padding gaps
            seg = unpacked_image[g_lo:g_hi]
            if not any(b not in (0x00, 0xCC, 0x90) for b in seg):
                continue
            # First check 16-byte aligned tail PLT stubs (e.g. `jmp vmp_stub; int3*11` or `call vmp_stub; ...`)
            pos = g_lo
            while pos < g_hi:
                # Skip leading padding (0xCC / 0x90 / 0x00)
                while pos < g_hi and unpacked_image[pos] in (0x00, 0xCC, 0x90):
                    pos += 1
                if pos >= g_hi:
                    break
                # Find end of this non-padding island (bounded by 4+ consecutive 0xCC/0x00 bytes or g_hi)
                end = pos
                while end < g_hi:
                    if end + 4 <= g_hi and unpacked_image[end : end + 4] in (b"\xcc\xcc\xcc\xcc", b"\x00\x00\x00\x00"):
                        break
                    end += 1
                if end > pos:
                    scan_code_range(pos, end)
                pos = end

    # Sort patches by RVA for deterministic output
    res.thunk_patches.sort(key=lambda p: p.start_rva)
    res.direct_iat_slots.sort(key=lambda d: d.rva)
    res.unresolved_vmp_refs.sort(key=lambda u: u.callsite_rva)
    return res
