# VMProtect 3.6–3.10.1 Safe Unpacker (`packer/`)

A fully safe, offline, Unicorn-sandboxed PE32+ (x86-64) unpacker, import/thunk rebuilder, and runnability auditor for VMProtect v3.6–v3.10.1 binaries.

## Safety Model
- **Never executes the target binary on the host OS.**
- **Never calls host `LoadLibrary`, `CreateProcess`, or `WinExec` on the target.**
- Runs the VMP loader and TLS callbacks strictly inside Unicorn Engine's software x86-64 CPU sandbox.
- Reads host Windows DLL export tables passively from disk via `pefile` (extracting authentic host `ntdll.dll` `Zw*` RVA ordering and real SSNs without loading them into the unpacker process).
- Always emits the unpacked PE (even when the binary cannot be made natively runnable), and prints an explicit **Runnability Verdict** with exact technical blockers when it is analysis-only.

## Architecture
- [`vmp_unpack.py`](vmp_unpack.py) — CLI entrypoint and pipeline orchestrator.
- [`pe_env.py`](pe_env.py) — Passive PE32+ parser, Win64 `.pdata` / `UNWIND_INFO` / `C_SCOPE_TABLE` SEH metadata parser, and synthetic host-DLL image builder (preserves exact host `ntdll.dll` `Zw*` RVA ordering and real SSNs).
- [`crc_accel.py`](crc_accel.py) — Generic IEEE CRC32 table finder (supports arbitrary 32-bit XOR-masked tables across VMP 3.6–3.10.1), mutated loop analyzer (`reg` and `[rsp+off]` operands), and self-verifying C-speed `zlib.crc32` accelerator.
- [`emu_loader.py`](emu_loader.py) — Unicorn x86-64 Windows loader sandbox:
  - Authentic `PEB64`, `TEB64`, `PEB_LDR_DATA` (all 3 doubly-linked lists), and `KUSER_SHARED_DATA` (including `NtProductType`, `ProductTypeIsValid`, `NativeProcessorArchitecture`).
  - Exact Windows kernel syscall validation order (`NtQueryInformationProcess`, `NtCreateDebugObject`, `NtQueryObject`, `NtSetInformationThread`/`NtQueryInformationThread`, `NtQuerySystemInformation`, `NtOpenSection`/`\KnownDlls\ntdll.dll`, `NtOpenFile`/`NtCreateSection`/`NtMapViewOfSection`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`).
  - Non-reentrant Win64 SEH dispatch (executes SEH filter funclets natively with exact `EstablisherFrame = FrameReg - FrameOffset` for VMP's `TF + rdtsc/cpuid + nop` single-step probes).
  - Stateful Win32 runtime/CRT stubs (`VirtualAlloc` near-address allocation + `WriteProcessMemory` for VMP `HookManager`, `Fls*`/`Tls*`, `Heap*`/`Local*`, `EncodePointer`/`DecodePointer`).
  - Automatic pause of per-byte image write hooks during LZMA decompression for JIT speed.
- [`import_fix.py`](import_fix.py) — Recovers intact direct IAT slots in `.rdata`/`.data` and de-obfuscates VMP protected import callsites in `.text` (`CALL_API`, `JMP_API`, `MOV_REG_API`, including 1B/2B REX-prefixed `push r64; call`, 5B `E8`/`E9`, 6B `48 E8` tail jumps, and `.text` ROP gadget bounces) via a fast Unicorn micro-emulator.
- [`pe_rebuild.py`](pe_rebuild.py) — Builds a 1:1 flat virtual-mapped PE32+ with `.idata2` (reusing intact in-place IAT runs where present, emitting inline `FF 15`/`FF 25`/`48 8B` patches or PLT trampolines for short callsites), strips VMP TLS loader callbacks while preserving app TLS callbacks, restores original `.pdata` when clean, strips invalid Authenticode/VMP-only `.reloc`, and clears `DYNAMIC_BASE`.
- [`runnability.py`](runnability.py) — Explicitly audits and reports one of:
  - `RUNNABLE_CLEAN` — OEP is native, 0 remaining VMP callsites/exports, all imports rebuilt cleanly.
  - `RUNNABLE_WITH_VMP_RUNTIME` — OEP is native, some self-contained VMP callsites remain without stale sandbox runtime pointers.
  - `NOT_RUNNABLE` — Unpacked PE is emitted for static analysis (IDA/Ghidra), with exact blockers listed (`VIRTUALIZED_OEP`, `STALE_VMP_RUNTIME_STATE`, unresolved scattered IAT slots, incomplete unpack, etc.).

## Usage

```bash
bin/vmp-unpack.bat <input.exe|dll> [-o <output.exe|dll>] [--report <report.json>] [--timeout 90] [-v]
# or directly:
python packer/vmp_unpack.py <input.exe|dll> [-o <output.exe|dll>] [--report <report.json>] [--timeout 90] [-v]
```

## Running the Synthetic VMP 3.10.1 Test Suite

```bash
python packer/tests/run_tests.py
```

The test suite unpacks and natively verifies benign C test EXE/DLL targets packed with VMProtect Professional v3.10.1 across Packer, Import Protection, Memory Protection, Anti-Debugger, Anti-VM, TLS Callbacks, Virtualized Function, and Virtualized OEP configurations.
