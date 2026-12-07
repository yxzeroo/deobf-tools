"""
vmp_unpack.py - Safe VMProtect 3.6-3.10.1 PE32+ Unpacker, Import Rebuilder, and Runnability Auditor.

Safety Guarantee:
  NEVER executes the target binary on the host OS and NEVER calls host LoadLibrary/CreateProcess.
  All target instructions run strictly inside Unicorn Engine's software x86-64 CPU sandbox,
  reading host Windows system DLL export tables passively from disk.

Usage:
  python vmp_unpack.py <input.exe|dll> [-o <output.exe|dll>] [--report <report.json>]
                       [--timeout 90] [--verbose]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from typing import Optional

from emu_loader import VmpUnpackEmulator
from import_fix import recover_imports_and_thunks
from pe_env import load_target_pe
from pe_rebuild import rebuild_pe
from runnability import evaluate_runnability


def default_output_path(input_path: str) -> str:
    base, ext = os.path.splitext(input_path)
    if ext:
        return f"{base}.unpacked{ext}"
    return f"{input_path}.unpacked.dll"


def unpack_file(
    input_path: str,
    output_path: Optional[str] = None,
    report_path: Optional[str] = None,
    timeout_sec: float = 90.0,
    verbose: bool = False,
) -> dict:
    t_total = time.time()
    out_path = output_path or default_output_path(input_path)

    print(f"[vmp-unpack] Loading PE: {input_path}", flush=True)
    target = load_target_pe(input_path)
    print(
        f"[vmp-unpack] Target: PE32+ {'DLL' if target.is_dll else 'EXE'} | "
        f"ImageBase=0x{target.image_base:x} SizeOfImage=0x{target.size_of_image:x} | "
        f"EP=0x{target.entry_rva:x} TLS={[hex(x) for x in target.tls_callbacks]}",
        flush=True,
    )
    print(
        f"[vmp-unpack] Sections: {len(target.orig_sections)} original, "
        f"{len(target.vmp_sections)} VMP ({', '.join(s.name for s in target.vmp_sections)})",
        flush=True,
    )

    # Step 1: Safe Unicorn sandbox unpack
    emu = VmpUnpackEmulator(target, timeout_sec=timeout_sec, verbose=verbose)
    trace = emu.run()
    print(
        f"[vmp-unpack] Emulation finished in {trace.elapsed_sec:.2f}s | "
        f"text_unpacked={trace.text_unpacked} OEP={hex(trace.oep_rva) if trace.oep_rva is not None else 'None'} | "
        f"CRC_accel={trace.crc_accel_hits}/{trace.crc_loops_found} SEH={trace.seh_dispatches} "
        f"SC={trace.syscall_count} API={trace.api_count}",
        flush=True,
    )
    if trace.error:
        print(f"[vmp-unpack] Emulation error: {trace.error}", flush=True)
    if trace.events:
        print(f"[vmp-unpack] Runtime events: {trace.events}", flush=True)

    # Step 2: Recover direct IAT slots + de-obfuscate VMP protected import thunks in .text
    t_imp = time.time()
    imp_res = recover_imports_and_thunks(
        target,
        bytes(trace.unpacked_image),
        trace.export_va_map,
        oep_rva=trace.oep_rva,
    )
    print(
        f"[vmp-unpack] Import recovery ({time.time()-t_imp:.2f}s): "
        f"direct_iat={len(imp_res.direct_iat_slots)} "
        f"dethunked_callsites={len(imp_res.thunk_patches)} "
        f"unique_imports={len(imp_res.all_imports)} "
        f"remaining_vmp_refs={len(imp_res.unresolved_vmp_refs)}",
        flush=True,
    )

    # Preliminary runnability audit (to know if OEP is virtualized before rebuilding headers)
    prelim = evaluate_runnability(target, trace, imp_res)

    # Step 3: Rebuild clean PE (always emits unpacked PE even if not runnable!)
    t_reb = time.time()
    reb = rebuild_pe(
        target,
        trace,
        imp_res,
        out_path,
        oep_is_virtualized=prelim.oep_is_virtualized,
    )
    print(
        f"[vmp-unpack] Rebuilt PE ({time.time()-t_reb:.2f}s): {reb.output_path} ({reb.output_size:,} bytes) | "
        f"DLLs={reb.import_dll_count} Funcs={reb.import_func_count} "
        f"(inline={reb.dethunked_inline}, plt={reb.dethunked_via_plt}, inplace_runs={reb.inplace_iat_runs}, "
        f"redir={reb.redirected_direct_refs}) pefile_ok={reb.pefile_verified}",
        flush=True,
    )
    if reb.tls_callbacks_removed or reb.tls_callbacks_kept:
        print(
            f"[vmp-unpack] TLS callbacks: kept={[hex(x) for x in reb.tls_callbacks_kept]} "
            f"removed_vmp={[hex(x) for x in reb.tls_callbacks_removed]}",
            flush=True,
        )

    # Step 4: Final runnability report incorporating exact rebuild stats
    report = evaluate_runnability(
        target,
        trace,
        imp_res,
        unpatched_thunks=reb.unpatched_thunks,
        unredirected_scattered_iat=reb.unredirected_scattered_iat,
    )
    report.stats["total_time_sec"] = round(time.time() - t_total, 2)
    report.stats["pefile_verified"] = reb.pefile_verified
    report.stats["dethunked_inline"] = reb.dethunked_inline
    report.stats["dethunked_via_plt"] = reb.dethunked_via_plt
    report.stats["inplace_iat_runs"] = reb.inplace_iat_runs
    report.stats["exception_dir_restored"] = reb.exception_dir_restored_to_orig_pdata

    print("\n" + "=" * 72, flush=True)
    print(report.format_text(), flush=True)
    print("=" * 72 + "\n", flush=True)

    full_json = {
        "input": os.path.abspath(input_path),
        "output": os.path.abspath(out_path),
        "runnability": asdict(report),
        "rebuild": asdict(reb),
        "vmp_unresolved_callsites": [
            {"rva": hex(u.callsite_rva), "mn": u.mnemonic, "target": hex(u.target_rva), "reason": u.reason}
            for u in imp_res.unresolved_vmp_refs[:500]
        ],
    }

    if report_path:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(full_json, f, indent=2)
        print(f"[vmp-unpack] Wrote JSON report: {report_path}", flush=True)

    return full_json


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Safe Unicorn-sandboxed VMProtect 3.6-3.10.1 PE32+ Unpacker & Runnability Auditor"
    )
    parser.add_argument("input", help="Path to VMProtect-packed x64 PE (.exe or .dll)")
    parser.add_argument("-o", "--output", default=None, help="Output unpacked PE path")
    parser.add_argument("--report", default=None, help="Optional JSON report output path")
    parser.add_argument("--timeout", type=float, default=90.0, help="Emulation timeout in seconds (default: 90)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose emulation trace logging")
    args = parser.parse_args()

    res = unpack_file(
        input_path=args.input,
        output_path=args.output,
        report_path=args.report,
        timeout_sec=args.timeout,
        verbose=args.verbose,
    )
    return 0 if res["runnability"]["stats"].get("text_unpacked") else 1


if __name__ == "__main__":
    raise SystemExit(main())
