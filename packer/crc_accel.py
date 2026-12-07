"""
crc_accel.py - Generic, self-verifying VMProtect 3.6-3.10.1 CRC32 loop detector
and hardware accelerator.

Finds every IEEE CRC32 lookup table (unmasked or XOR-masked with any 32-bit key)
inside VMP sections, follows mutated control flow from each RIP-relative table
load to extract the loop entry and operands (register or [rsp+off]), and lets the
emulator self-verify each loop on first execution before C-speed zlib acceleration.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import capstone
from capstone import x86 as cs_x86


def _make_ieee_crc32_table() -> List[int]:
    tbl = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ 0xEDB88320) if (c & 1) else (c >> 1)
        tbl.append(c & 0xFFFFFFFF)
    return tbl


IEEE_CRC32_TABLE = _make_ieee_crc32_table()
# Precompute deltas T[i] ^ T[0] (T[0] == 0, so delta[i] == T[i])
_DELTA_1 = IEEE_CRC32_TABLE[1]  # 0x77073096
_DELTA_2 = IEEE_CRC32_TABLE[2]  # 0xEE0E612C
_DELTA_3 = IEEE_CRC32_TABLE[3]  # 0x990951BA

# Canonical 64-bit register name mapping for any sub-register
_REG_TO_64: Dict[int, str] = {}
for _name64, _subs in [
    ("rax", (cs_x86.X86_REG_RAX, cs_x86.X86_REG_EAX, cs_x86.X86_REG_AX, cs_x86.X86_REG_AL, cs_x86.X86_REG_AH)),
    ("rcx", (cs_x86.X86_REG_RCX, cs_x86.X86_REG_ECX, cs_x86.X86_REG_CX, cs_x86.X86_REG_CL, cs_x86.X86_REG_CH)),
    ("rdx", (cs_x86.X86_REG_RDX, cs_x86.X86_REG_EDX, cs_x86.X86_REG_DX, cs_x86.X86_REG_DL, cs_x86.X86_REG_DH)),
    ("rbx", (cs_x86.X86_REG_RBX, cs_x86.X86_REG_EBX, cs_x86.X86_REG_BX, cs_x86.X86_REG_BL, cs_x86.X86_REG_BH)),
    ("rsp", (cs_x86.X86_REG_RSP, cs_x86.X86_REG_ESP, cs_x86.X86_REG_SP, cs_x86.X86_REG_SPL)),
    ("rbp", (cs_x86.X86_REG_RBP, cs_x86.X86_REG_EBP, cs_x86.X86_REG_BP, cs_x86.X86_REG_BPL)),
    ("rsi", (cs_x86.X86_REG_RSI, cs_x86.X86_REG_ESI, cs_x86.X86_REG_SI, cs_x86.X86_REG_SIL)),
    ("rdi", (cs_x86.X86_REG_RDI, cs_x86.X86_REG_EDI, cs_x86.X86_REG_DI, cs_x86.X86_REG_DIL)),
    ("r8",  (cs_x86.X86_REG_R8,  cs_x86.X86_REG_R8D, cs_x86.X86_REG_R8W, cs_x86.X86_REG_R8B)),
    ("r9",  (cs_x86.X86_REG_R9,  cs_x86.X86_REG_R9D, cs_x86.X86_REG_R9W, cs_x86.X86_REG_R9B)),
    ("r10", (cs_x86.X86_REG_R10, cs_x86.X86_REG_R10D, cs_x86.X86_REG_R10W, cs_x86.X86_REG_R10B)),
    ("r11", (cs_x86.X86_REG_R11, cs_x86.X86_REG_R11D, cs_x86.X86_REG_R11W, cs_x86.X86_REG_R11B)),
    ("r12", (cs_x86.X86_REG_R12, cs_x86.X86_REG_R12D, cs_x86.X86_REG_R12W, cs_x86.X86_REG_R12B)),
    ("r13", (cs_x86.X86_REG_R13, cs_x86.X86_REG_R13D, cs_x86.X86_REG_R13W, cs_x86.X86_REG_R13B)),
    ("r14", (cs_x86.X86_REG_R14, cs_x86.X86_REG_R14D, cs_x86.X86_REG_R14W, cs_x86.X86_REG_R14B)),
    ("r15", (cs_x86.X86_REG_R15, cs_x86.X86_REG_R15D, cs_x86.X86_REG_R15W, cs_x86.X86_REG_R15B)),
]:
    for _r in _subs:
        _REG_TO_64[_r] = _name64


@dataclass
class CrcLoopSpec:
    loop_va: int
    table_va: int
    mask_k: int
    acc_reg: str                           # e.g. 'rdx'
    ptr_loc: Tuple[str, object]            # ('reg', 'r10') or ('rsp', 0)
    cnt_loc: Tuple[str, object]            # ('reg', 'rcx') or ('rsp', 8)
    direction: int = 1                     # +1 or -1
    verified: Optional[bool] = None        # None=untested, True=verified, False=disabled


def find_crc32_tables(vmem: bytes, img_base: int, scan_ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """
    Scan scan_ranges [(rva_start, rva_end), ...] for 1024-byte IEEE CRC32 tables
    (unmasked or XOR-masked by any 32-bit key K).
    Returns list of (table_va, mask_k).
    """
    tables: List[Tuple[int, int]] = []
    seen = set()

    for rva_lo, rva_hi in scan_ranges:
        rva_lo = max(0, rva_lo)
        rva_hi = min(len(vmem), rva_hi)
        if rva_hi - rva_lo < 1024:
            continue

        # Fast 4-byte aligned scan via memoryview of uint32
        # Check non-4-byte offsets too only if aligned scan finds nothing?
        # VMProtect aligns tables on 4 or 1 byte; checking all offsets in Python is slow,
        # so do 4-byte aligned fast pass first, and if 0 hits, check off%4 in (1,2,3).
        for align_off in (0, 1, 2, 3):
            start = rva_lo + align_off
            end = rva_hi - 1024
            if start > end:
                continue
            n_dwords = (rva_hi - start) // 4
            if n_dwords < 256:
                continue
            mv = memoryview(vmem)[start : start + n_dwords * 4].cast("I")
            limit = n_dwords - 256
            i = 0
            while i <= limit:
                k = mv[i]
                if (mv[i + 1] ^ k) == _DELTA_1:
                    if (mv[i + 2] ^ k) == _DELTA_2 and (mv[i + 3] ^ k) == _DELTA_3:
                        # Verify full 256-entry table
                        ok = True
                        for j in range(4, 256):
                            if (mv[i + j] ^ k) != IEEE_CRC32_TABLE[j]:
                                ok = False
                                break
                        if ok:
                            t_rva = start + i * 4
                            if t_rva not in seen:
                                seen.add(t_rva)
                                tables.append((img_base + t_rva, int(k)))
                            i += 256
                            continue
                i += 1
            if align_off == 0 and tables:
                # VMProtect tables are always 4-byte aligned when present; skip unaligned passes if we found tables
                break

    return tables


def _find_rip_lea_xrefs(
    vmem: bytes,
    img_base: int,
    scan_ranges: List[Tuple[int, int]],
    table_vas: Dict[int, int],
) -> Dict[int, List[Tuple[int, str]]]:
    """
    Fast byte-level search for RIP-relative `lea r64, [rip + disp32]` targeting any table_va.
    Pattern: REX (0x48 or 0x4C), 0x8D, ModRM with mod==00 and rm==101 ((modrm & 0xC7) == 0x05), disp32.
    Returns {table_va: [(lea_va, reg64_name), ...]}.
    """
    REG_LOW = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
    REG_HI = ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

    hits: Dict[int, List[Tuple[int, str]]] = {va: [] for va in table_vas}
    if not table_vas:
        return hits

    min_t = min(table_vas.keys())
    max_t = max(table_vas.keys())

    for rva_lo, rva_hi in scan_ranges:
        rva_lo = max(0, rva_lo)
        rva_hi = min(len(vmem), rva_hi)
        if rva_hi - rva_lo < 7:
            continue

        # Search for 0x8D preceded by 0x48 or 0x4C (or 0x49/0x4D, though REX.B=0 for RIP-rel)
        pos = rva_lo + 1
        end = rva_hi - 6
        while True:
            idx = vmem.find(b"\x8d", pos, end)
            if idx == -1:
                break
            pos = idx + 1
            rex = vmem[idx - 1]
            if (rex & 0xFA) != 0x48:  # 0x48, 0x49, 0x4C, 0x4D (W=1, X=0)
                continue
            modrm = vmem[idx + 1]
            if (modrm & 0xC7) != 0x05:
                continue
            disp = struct.unpack_from("<i", vmem, idx + 2)[0]
            lea_rva = idx - 1
            target_va = img_base + lea_rva + 7 + disp
            if min_t <= target_va <= max_t and target_va in table_vas:
                reg_idx = (modrm >> 3) & 7
                reg_name = REG_HI[reg_idx] if (rex & 0x04) else REG_LOW[reg_idx]
                hits[target_va].append((img_base + lea_rva, reg_name))

    return hits


def _follow_straight_insns(
    md: capstone.Cs,
    vmem: bytes,
    img_base: int,
    start_va: int,
    max_insns: int = 120,
) -> List[capstone.CsInsn]:
    """
    Disassemble forward from start_va, following unconditional jmp and single-step
    opaque call-next (`call $+5`) sequences, stopping after a backward conditional
    branch (the CRC loop backedge) or invalid code.
    """
    insns: List[capstone.CsInsn] = []
    va = start_va
    visited = set()

    for _ in range(max_insns):
        rva = va - img_base
        if rva < 0 or rva + 15 > len(vmem):
            break
        if va in visited:
            break
        visited.add(va)

        dec = list(md.disasm(vmem[rva : rva + 16], va, count=1))
        if not dec:
            break
        ins = dec[0]
        insns.append(ins)

        mn = ins.mnemonic
        # Follow unconditional direct jmp
        if mn == "jmp" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            va = ins.operands[0].imm
            continue
        # Follow direct call if it's a short call-over-nothing (`call $+5`) or call into mutated block
        # (in VMP 3.6-3.10.1, `call target` inside a CRC loop may enter a mutated continuation chunk that cleans rsp)
        if mn == "call" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            tgt = ins.operands[0].imm
            if tgt == ins.address + ins.size:
                va = tgt
                continue
            # Check if tgt is inside same VMP section and doesn't look like a normal function call
            if abs(tgt - va) < 0x2000000:
                # Follow into mutated chunk if not yet seen; keep linear path
                va = tgt
                continue

        # Stop if this is a conditional back-branch (likely loop backedge `jne loop_va`)
        if mn in ("jne", "jnz", "ja", "jg", "jae", "jge") and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            tgt = ins.operands[0].imm
            if tgt in visited:
                break

        if mn in ("ret", "retn", "iretq", "int3", "ud2"):
            break

        va = ins.address + ins.size

    return insns


def _analyze_crc_loop(
    md: capstone.Cs,
    vmem: bytes,
    img_base: int,
    lea_va: int,
    table_reg: str,
    table_va: int,
    mask_k: int,
) -> Optional[CrcLoopSpec]:
    """
    Trace instructions starting right after `lea table_reg, [rip + ...]` to extract:
      - loop_va (target of the loop backedge jne/jnz)
      - acc_reg (register shifted right by 8 and XORed with table dword)
      - ptr_loc (('reg', r) or ('rsp', off)) and direction (+1 or -1)
      - cnt_loc (('reg', r) or ('rsp', off))
    """
    insns = _follow_straight_insns(md, vmem, img_base, lea_va + 7, max_insns=140)
    if len(insns) < 6:
        return None

    # Locate the table lookup: `mov r32, dword ptr [table_reg + idx_reg*4]` (or `xor acc, dword ptr [table_reg + idx*4]`)
    table_lookup_idx = None
    idx_reg: Optional[str] = None
    lookup_dst_reg: Optional[str] = None
    for i, ins in enumerate(insns):
        if ins.mnemonic in ("mov", "xor") and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_MEM and op1.mem.scale == 4:
                b_nm = _REG_TO_64.get(op1.mem.base)
                i_nm = _REG_TO_64.get(op1.mem.index)
                if b_nm == table_reg and i_nm:
                    table_lookup_idx = i
                    idx_reg = i_nm
                    lookup_dst_reg = _REG_TO_64.get(op0.reg)
                    break

    if table_lookup_idx is None or not idx_reg:
        return None

    # Find the backedge branch (`jne`/`jnz`) after table_lookup_idx that jumps to an earlier insn in `insns`
    va_to_idx = {ins.address: i for i, ins in enumerate(insns)}
    backedge_idx = None
    loop_start_idx = None
    for i in range(table_lookup_idx + 1, len(insns)):
        ins = insns[i]
        if ins.mnemonic in ("jne", "jnz", "ja", "jg") and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            tgt = ins.operands[0].imm
            if tgt in va_to_idx and va_to_idx[tgt] <= table_lookup_idx:
                backedge_idx = i
                loop_start_idx = va_to_idx[tgt]
                break

    if backedge_idx is None or loop_start_idx is None:
        return None

    loop_insns = insns[loop_start_idx : backedge_idx + 1]
    loop_va = loop_insns[0].address

    # Track RSP delta through the loop so [rsp + off] references map back to loop-entry RSP!
    rsp_delta = 0
    rsp_deltas: List[int] = []
    # Also track immediate constants loaded into registers (for `[r10 + rsi - const]` anti-analysis trick!)
    const_regs: Dict[str, int] = {}
    const_regs_at: List[Dict[str, int]] = []

    for ins in loop_insns:
        rsp_deltas.append(rsp_delta)
        const_regs_at.append(dict(const_regs))
        mn = ins.mnemonic
        if mn == "push":
            rsp_delta -= 8
        elif mn == "pushfq":
            rsp_delta -= 8
        elif mn == "pop":
            rsp_delta += 8
            if ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
                const_regs.pop(_REG_TO_64.get(ins.operands[0].reg, ""), None)
        elif mn == "popfq":
            rsp_delta += 8
        elif mn == "call":
            rsp_delta -= 8
        elif mn == "lea" and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG and _REG_TO_64.get(op0.reg) == "rsp":
                if op1.type == cs_x86.X86_OP_MEM and _REG_TO_64.get(op1.mem.base) == "rsp" and op1.mem.index == 0:
                    rsp_delta += op1.mem.disp
        elif mn in ("add", "sub") and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG and _REG_TO_64.get(op0.reg) == "rsp" and op1.type == cs_x86.X86_OP_IMM:
                rsp_delta += op1.imm if mn == "add" else -op1.imm
            elif op0.type == cs_x86.X86_OP_REG:
                const_regs.pop(_REG_TO_64.get(op0.reg, ""), None)
        elif mn == "mov" and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG:
                r0 = _REG_TO_64.get(op0.reg, "")
                if op1.type == cs_x86.X86_OP_IMM:
                    const_regs[r0] = op1.imm & 0xFFFFFFFFFFFFFFFF
                else:
                    const_regs.pop(r0, None)
        elif ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            const_regs.pop(_REG_TO_64.get(ins.operands[0].reg, ""), None)

    # 1. Identify acc_reg: register shifted right by 8 (`shr acc, 8`) inside the loop
    acc_reg: Optional[str] = None
    for ins in loop_insns:
        if ins.mnemonic == "shr" and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_IMM and op1.imm == 8:
                cand = _REG_TO_64.get(op0.reg)
                if cand and cand != "rsp":
                    acc_reg = cand
                    break
    if not acc_reg and lookup_dst_reg:
        # Fallback: check `xor r, lookup_dst_reg`
        for ins in loop_insns:
            if ins.mnemonic == "xor" and len(ins.operands) == 2:
                op0, op1 = ins.operands
                if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_REG:
                    if _REG_TO_64.get(op1.reg) == lookup_dst_reg:
                        acc_reg = _REG_TO_64.get(op0.reg)
                        break
    if not acc_reg:
        return None

    # 2. Identify cnt_loc (the register or [rsp+off] decremented right before backedge)
    #    and ptr_loc (the register or [rsp+off] incremented/decremented and used to read the byte).
    def _loc_of_op(op, idx_in_loop: int) -> Optional[Tuple[str, object]]:
        if op.type == cs_x86.X86_OP_REG:
            r = _REG_TO_64.get(op.reg)
            if r and r != "rsp":
                return ("reg", r)
        elif op.type == cs_x86.X86_OP_MEM and _REG_TO_64.get(op.mem.base) == "rsp" and op.mem.index == 0 and op.size == 8:
            return ("rsp", op.mem.disp + rsp_deltas[idx_in_loop])
        return None

    # Collect all inc/dec/add±1/sub±1 operations on non-acc, non-table, non-idx locations in loop
    mod_ops: List[Tuple[int, Tuple[str, object], int]] = []  # (loop_idx, loc, step_dir)
    for i, ins in enumerate(loop_insns[:-1]):
        mn = ins.mnemonic
        loc = None
        step = 0
        if mn == "inc" and len(ins.operands) == 1:
            loc = _loc_of_op(ins.operands[0], i)
            step = 1
        elif mn == "dec" and len(ins.operands) == 1:
            loc = _loc_of_op(ins.operands[0], i)
            step = -1
        elif mn == "add" and len(ins.operands) == 2 and ins.operands[1].type == cs_x86.X86_OP_IMM:
            imm = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if imm == 1:
                loc = _loc_of_op(ins.operands[0], i)
                step = 1
            elif imm == 0xFFFFFFFFFFFFFFFF:
                loc = _loc_of_op(ins.operands[0], i)
                step = -1
        elif mn == "sub" and len(ins.operands) == 2 and ins.operands[1].type == cs_x86.X86_OP_IMM:
            imm = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if imm == 1:
                loc = _loc_of_op(ins.operands[0], i)
                step = -1
            elif imm == 0xFFFFFFFFFFFFFFFF:
                loc = _loc_of_op(ins.operands[0], i)
                step = 1
        if loc is not None and loc != ("reg", acc_reg) and loc != ("reg", table_reg):
            # Ignore junk mutations on [rsp + off] where off < 0 (pushed junk slots below entry RSP)
            if loc[0] == "rsp" and loc[1] < 0:
                continue
            mod_ops.append((i, loc, step))

    # The LAST decrement (`step == -1`) before the backedge `jne` is ALWAYS the loop counter `cnt_loc`!
    cnt_loc: Optional[Tuple[str, object]] = None
    cnt_mod_idx = -1
    for i, loc, step in reversed(mod_ops):
        if step == -1 and loc != ("reg", idx_reg):
            cnt_loc = loc
            cnt_mod_idx = i
            break
    if cnt_loc is None:
        return None

    # Find the byte load (`movzx dst, byte ptr [...]` or `mov dst8, byte ptr [...]`) before table_lookup
    rel_lookup = table_lookup_idx - loop_start_idx
    ptr_candidates_from_load: List[str] = []
    byte_load_idx = -1
    for i in range(rel_lookup - 1, -1, -1):
        ins = loop_insns[i]
        if ins.mnemonic in ("movzx", "mov") and len(ins.operands) == 2:
            op0, op1 = ins.operands
            if op0.type == cs_x86.X86_OP_REG and op1.type == cs_x86.X86_OP_MEM and op1.size == 1:
                dst_r = _REG_TO_64.get(op0.reg)
                b_nm = _REG_TO_64.get(op1.mem.base)
                i_nm = _REG_TO_64.get(op1.mem.index)
                byte_load_idx = i
                # Prefer the base/index register that is NOT dst_r (because VMP mutates `[ptr + dst*scale - const]`!)
                if b_nm and b_nm not in ("rsp", table_reg, dst_r):
                    ptr_candidates_from_load.append(b_nm)
                if i_nm and i_nm not in ("rsp", table_reg, dst_r):
                    ptr_candidates_from_load.append(i_nm)
                # Also allow b_nm == dst_r (when ptr was loaded into dst_r from [rsp+off], e.g. VMP 3.8!)
                if b_nm and b_nm not in ("rsp", table_reg) and b_nm not in ptr_candidates_from_load:
                    ptr_candidates_from_load.append(b_nm)
                break

    # Resolve ptr_loc and direction:
    # Case A: An incremented/decremented location (other than cnt_loc) matches a register in ptr_candidates_from_load
    ptr_loc: Optional[Tuple[str, object]] = None
    direction = 1

    # Check if any mod_op matches ('reg', cand) directly
    for i, loc, step in mod_ops:
        if i == cnt_mod_idx or loc == cnt_loc:
            continue
        if loc[0] == "reg" and loc[1] in ptr_candidates_from_load:
            ptr_loc = loc
            direction = step
            break

    # Case B: VMP 3.8 stack-slot pointer (`mov r9, [rsp + ...]; movzx r9d, byte ptr [r9]; ... inc qword ptr [rsp + off]`)
    if ptr_loc is None:
        # Check if there is a non-negative [rsp + off] mod_op (distinct from cnt_loc)
        rsp_mods = [(i, loc, step) for i, loc, step in mod_ops if loc[0] == "rsp" and loc != cnt_loc]
        if rsp_mods:
            # Prefer the last [rsp + off] mod_op (usually right before `dec [rsp+8]`)
            _, ptr_loc, direction = rsp_mods[-1]

    # Case C: Fallback to first non-dst_r register from byte load if no mod_op matched (e.g. `lea ptr, [ptr+1]`)
    if ptr_loc is None and ptr_candidates_from_load:
        for cand in ptr_candidates_from_load:
            if ("reg", cand) != cnt_loc:
                # Check if `cand` was loaded from [rsp + off] before byte_load_idx
                loaded_rsp = None
                for j in range(max(0, byte_load_idx)):
                    ins = loop_insns[j]
                    if ins.mnemonic == "mov" and len(ins.operands) == 2:
                        op0, op1 = ins.operands
                        if op0.type == cs_x86.X86_OP_REG and _REG_TO_64.get(op0.reg) == cand:
                            if op1.type == cs_x86.X86_OP_MEM and _REG_TO_64.get(op1.mem.base) == "rsp" and op1.size == 8:
                                loaded_rsp = ("rsp", op1.mem.disp + rsp_deltas[j]) if op1.mem.index == 0 else None
                                break
                ptr_loc = loaded_rsp if (loaded_rsp and loaded_rsp != cnt_loc) else ("reg", cand)
                break

    if ptr_loc is None or cnt_loc is None or ptr_loc == cnt_loc:
        return None

    return CrcLoopSpec(
        loop_va=loop_va,
        table_va=table_va,
        mask_k=mask_k,
        acc_reg=acc_reg,
        ptr_loc=ptr_loc,
        cnt_loc=cnt_loc,
        direction=direction,
    )


def discover_crc_loops(
    vmem: bytes,
    img_base: int,
    scan_ranges: List[Tuple[int, int]],
) -> Dict[int, CrcLoopSpec]:
    """
    Discover all VMProtect V_CRC32 loops inside `scan_ranges` [(rva_start, rva_end), ...].
    Returns {loop_va: CrcLoopSpec}.
    """
    tables = find_crc32_tables(vmem, img_base, scan_ranges)
    if not tables:
        return {}

    table_map = {va: k for va, k in tables}
    xrefs = _find_rip_lea_xrefs(vmem, img_base, scan_ranges, table_map)

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    loops: Dict[int, CrcLoopSpec] = {}
    for t_va, mask_k in tables:
        for lea_va, reg_name in xrefs.get(t_va, []):
            spec = _analyze_crc_loop(md, vmem, img_base, lea_va, reg_name, t_va, mask_k)
            if spec is not None and spec.loop_va not in loops:
                loops[spec.loop_va] = spec

    return loops
