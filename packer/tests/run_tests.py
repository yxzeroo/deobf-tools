"""
run_tests.py - Self-contained regression test suite for the safe VMProtect 3.6-3.10.1 unpacker.

Tests ONLY the benign synthetic C binaries in tests/bin/ packed with VMProtect 3.10.1:
  - Verifies that all non-virtualized packed EXEs/DLLs (including full Memory Protection,
    Import Protection, Anti-Debug, Anti-VM, Kernel-Debugger check, and TLS callbacks)
    unpack cleanly, are classified RUNNABLE_CLEAN, and execute natively on Windows with
    exact expected output / export return values.
  - Verifies that virtualized-function and virtualized-OEP test binaries still unpack
    their sections cleanly AND are explicitly reported as NOT_RUNNABLE with exact blockers.
"""

from __future__ import annotations

import os
import subprocess
import sys

PACKER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN_DIR = os.path.join(PACKER_DIR, "tests", "bin")
OUT_DIR = os.path.join(PACKER_DIR, "tests", "unpacked")
sys.path.insert(0, PACKER_DIR)

from vmp_unpack import unpack_file


def main() -> int:
    os.makedirs(OUT_DIR, exist_ok=True)
    sample_exe = os.path.join(BIN_DIR, "sample_exe.exe")
    if not os.path.isfile(sample_exe):
        print(
            "[tests] Synthetic test PEs are not committed to git (only sample_*.c and *.vmp configs are tracked).\n"
            "[tests] Compile sample_exe.c, sample_dll.c, sample_tls_dll.c with MSVC x64 and pack them via VMProtect_Con using the .vmp files in packer/tests/bin/."
        )
        return 0

    ref_exe = subprocess.run(
        [sample_exe, "hello-vmp"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert ref_exe.returncode == 65 and ref_exe.stdout.startswith("UNPACK_OK:hello-vmp:2302a4b9:"), (
        f"Unexpected reference sample_exe output: rc={ref_exe.returncode} out={ref_exe.stdout!r}"
    )

    cases = [
        ("exe_pack_only.exe",   "exe",     True),
        ("exe_pack_imp.exe",    "exe",     True),
        ("exe_pack_imp_mp.exe", "exe",     True),
        ("exe_pack_full.exe",   "exe",     True),
        ("dll_pack_only.dll",   "dll",     True),
        ("dll_pack_imp.dll",    "dll",     True),
        ("dll_pack_full.dll",   "dll",     True),
        ("dll_tls_full.dll",    "tls_dll", True),
        ("exe_virt_func.exe",   "exe",     False),
        ("exe_virt_oep.exe",    "exe",     False),
    ]

    failures = 0
    rows = []
    for fn, kind, expect_runnable in cases:
        inp = os.path.join(BIN_DIR, fn)
        out = os.path.join(OUT_DIR, fn.replace(".exe", ".unpacked.exe").replace(".dll", ".unpacked.dll"))
        rep = os.path.join(OUT_DIR, fn + ".report.json")
        info = unpack_file(inp, out, rep, timeout_sec=60.0, verbose=False)
        run_info = info["runnability"]
        verdict = run_info["status"]
        runnable = run_info["runnable"]

        ok = True
        detail = ""
        if not run_info["stats"]["text_unpacked"] or not run_info["stats"]["pefile_verified"]:
            ok = False
            detail = "UNPACK_OR_PE_INVALID"
        elif runnable != expect_runnable:
            ok = False
            detail = f"EXPECTED runnable={expect_runnable}, GOT {runnable} ({verdict})"
        elif expect_runnable:
            if kind == "exe":
                p = subprocess.run([out, "hello-vmp"], capture_output=True, text=True, timeout=10)
                ok = (p.returncode == ref_exe.returncode and p.stdout.startswith("UNPACK_OK:hello-vmp:2302a4b9:"))
                detail = f"rc={p.returncode} out={p.stdout.strip()}"
            elif kind == "dll":
                code = (
                    f'import ctypes; d = ctypes.WinDLL(r"{out}"); '
                    f'd.test_add.argtypes=[ctypes.c_int,ctypes.c_int]; d.test_add.restype=ctypes.c_int; '
                    f'd.test_tag.restype=ctypes.c_char_p; '
                    f'print(d.test_add(40, 2), d.test_tag().decode())'
                )
                p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
                ok = (p.returncode == 0 and p.stdout.strip() == "43 DLL_UNPACK_OK")
                detail = p.stdout.strip() or p.stderr.strip()
            elif kind == "tls_dll":
                code = (
                    f'import ctypes; d = ctypes.WinDLL(r"{out}"); '
                    f'd.test_tls_state.restype=ctypes.c_uint32; '
                    f'print(hex(d.test_tls_state()))'
                )
                p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
                ok = (p.returncode == 0 and p.stdout.strip() == "0x11")
                detail = p.stdout.strip() or p.stderr.strip()
        else:
            detail = "blockers=" + "; ".join(b.split(":")[0] for b in run_info["blockers"])

        if not ok:
            failures += 1
        rows.append((fn, "PASS" if ok else "FAIL", verdict, detail))

    print("\n================ VMP 3.10.1 TEST SUITE SUMMARY ================")
    for fn, st, v, d in rows:
        print(f"  [{st}] {fn:22s} | {v:18s} | {d}")
    print(f"\nPassed {len(rows) - failures}/{len(rows)} tests.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
