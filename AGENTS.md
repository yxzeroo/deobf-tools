# AGENTS.md — Agent Playbook for `deobf-tools`

Concise operational reference for an AI agent reversing a new obfuscated Java/native client using this toolkit.

## Non-Negotiable Rules
1. **NEVER execute untrusted target binaries or JARs on the host OS.** Do not run `java -jar <target>`, `LoadLibrary`, `ctypes.WinDLL`, `subprocess`, or `Start-Process` on target files.
2. **Always use the unified launchers in `bin/`** (or `java -jar bin/<jar>` with JDK 21+ / `python <subdir>/<script>.py`). Do not waste turns hunting for ASM JARs or JDK 21 — `bin/*.bat` auto-discovers JDK 21+ and `bin/*.jar` bundles ASM 9.9.
3. **Do not commit or add real client binaries/names into `deobf-tools/` or its tests.** Keep every tool generic and target-agnostic.

---

## Triage Decision Tree

1. **Got a Windows x64 PE (`.exe` / `.dll`) packed with VMProtect 3.6–3.10.1?**
   - Run:
     ```bash
     bin/vmp-unpack.bat <target.dll> -o <out.unpacked.dll> --report <unpack.json> --timeout 90
     ```
   - Read the printed **Runnability Verdict** (and `unpack.json`):
     - `RUNNABLE_CLEAN`: All sections unpacked, OEP native, 0 remaining VMP callsites, `.idata2` rebuilt, VMP TLS loader callback stripped (app TLS callbacks preserved), original `.pdata` restored.
     - `RUNNABLE_WITH_VMP_RUNTIME`: OEP native, minor self-contained VMP callsites remain with no stale sandbox pointers.
     - `NOT_RUNNABLE`: Unpacked PE is still emitted and clean for **IDA / Ghidra / `jnirev`**, with exact blockers listed (`VIRTUALIZED_OEP`, `STALE_VMP_RUNTIME_STATE`, remaining `.text -> VMP` callsite list in `unpack.json`). Do **not** assume it can run natively without devirtualization.
   - Note: Pass `-v` only when diagnosing a timeout or unexpected halt; default output is concise.

2. **Got a ZKM-obfuscated JAR?**
   - First pass (auto-detects LongKey runtime, DES string/int/long decryptors, LocalIndy member hiding, flattening, opaque predicates, and runs safe per-class CFG polish):
     ```bash
     bin/zkm.bat rewrite <in.jar> <step1.jar> <strings.txt> <report.txt> - - <libs.jar|-> -
     ```
     - Optional args: `[extraSitesTsv|-] [liveKeysTsv|-] [libsJar|-] [prefixesCsv|-]`.
     - Provide `libs.jar` (or `-`) if classes extend external libraries so `COMPUTE_FRAMES` resolves common superclasses cleanly.
   - If the JAR uses ZKM 7-key XOR strings/numbers instead of DES:
     ```bash
     bin/zkm.bat xor-strings <in.jar> <rep_str_dir> <step_str.jar>
     bin/zkm.bat xor-nums    <step_str.jar> <rep_num_dir> <step_num.jar>
     ```
   - If you recovered a ZKM `changeLogFileOut` mapping:
     ```bash
     bin/zkm.bat changelog <in.jar> <changelog.txt> <rep_dir> <renamed.jar>
     ```
   - Always run lambda bridge restoration before decompiling:
     ```bash
     bin/zkm.bat lambdas <step1.jar> <step2.jar>
     ```
   - Targeted post-passes if residual obfuscation remains on specific classes:
     ```bash
     bin/zkm.bat flow-clean <in.jar> <out.jar> [libs.jar]
     bin/zkm.bat flow-clean clean-clinit-nopad <in.jar> <out.jar> <libs.jar>
     bin/zkm.bat flow-clean clean-dead-catches <in.jar> <outDir> <pkg/Cls1> [pkg/Cls2 ...]
     bin/zkm.bat flow-clean fold-opaque <in.jar> <outDir> [--getters <tsv>] <pkg/Cls1> [...]
     bin/zkm.bat cfg-polish <in.jar> <out.jar> <report.tsv> [flags...]
     ```
   - Hybrid JNIC + ZKM classes (where ZKM keys or DES blobs cross into native methods):
     ```bash
     bin/zkm.bat jnic-bridge <decode-jnic-zkm|export-hybrid-indy|export-call-keys|export-param-keys|export-hybrid-des> <args...>
     ```

3. **Decompiling a cleaned JAR to Java source?**
   - Use our forked Vineflower 1.12.0 (`-dbf=1` is ON by default; fixes `Object[]` double-to-float narrowing, `for (byte/short)` loop narrowing, weird unicode char literals, enum switch crashes, nested-class/missing-class NPEs):
     ```bash
     bin/vineflower.bat <clean.jar> <out_src_dir>
     ```
   - Add `-log=ERROR` to keep stdout quiet.

4. **Got an unpacked x64 Windows JNI native DLL (JNIC, NativeObfuscator, custom C/C++/Rust JNI)?**
   - **Layer 1 (Unicorn Mock-JVM probe -> `session.json`):**
     ```bash
     bin/jnirev.bat probe <unpacked.dll> --jar <companion.jar> --out <session.json>
     ```
     - Useful flags: `--no-dllmain`, `--trace-globals 60`, `--patch-file 0xRVA=<blob.bin>`, `--patch-hex 0xRVA=01`, `--string-pool <pool.bin>`.
     - Single-method Java/JNI call trace:
       ```bash
       bin/jnirev.bat trace <unpacked.dll> --rva 0x12345 --desc "(I)V" --this-cls pkg/Foo --run-onload
       ```
   - **Layer 2 (IDA Pro / `idalib` auto-annotator & Hex-Rays batch decompiler):**
     ```python
     import sys; sys.path.insert(0, r"<path-to-deobf-tools>/jni")
     import jnirev_ida
     jnirev_ida.apply_session_in_ida("session.json", export_c_dir="out_c", max_decompile=50)
     ```
   - **Layer 3 (Hex-Rays JNI-C -> readable Java pseudocode lifter):**
     ```bash
     bin/jnirev-lift.bat <out_c_dir> --session <session.json> --out <out_java_dir>
     ```

5. **Rebuilt the decompiled Java client and want to verify bytecode correctness?**
   - Catch `Object[]` argument-packing boxing/cast/length mismatches (`ClassCastException` / `AIOOBE` bugs):
     ```bash
     bin/verify.bat boxing <compiled_classes_dir_or_jar>
     ```
   - Catch `super.foo()` turned into infinite recursive `this.foo()` by decompilation:
     ```bash
     bin/verify.bat supers <deobf.jar> <decompiled_src_root>
     ```
   - Check structural parity (superclass, fields, methods, instruction & native counts) vs original JAR:
     ```bash
     bin/verify.bat parity <compiled_classes_dir> <deobf.jar> <pkg/ClassA> [pkg/ClassB ...]
     ```

---

## Tool Directory Map

| Path | Role | Entry / Docs |
|---|---|---|
| `bin/` | Prebuilt fat JARs + `.bat` launchers (auto-finds JDK 21+) | `zkm.bat`, `verify.bat`, `vineflower.bat`, `vmp-unpack.bat`, `jnirev.bat`, `jnirev-lift.bat` |
| `packer/` | Safe Unicorn VMProtect 3.6–3.10.1 unpacker & runnability auditor | [`packer/README.md`](packer/README.md) |
| `zkm/` | Pure-static ZKM deobfuscator sources (`ZkmCli`) | [`zkm/README.md`](zkm/README.md) |
| `deobf-vineflower/` | Forked Vineflower 1.12.0 source | [`deobf-vineflower/README.md`](deobf-vineflower/README.md) |
| `jni/` | 3-layer offline JNI native RE toolkit | [`jni/README.md`](jni/README.md) |
| `verify/` | Static post-decompilation bytecode/source verifier sources (`VerifyCli`) | [`verify/README.md`](verify/README.md) |
| `lib/` | Vendored ASM 9.9 JARs | Used by `scripts/build_jars.py` |
| `scripts/` | Reproducible PII-audited fat-JAR builder | [`scripts/build_jars.py`](scripts/build_jars.py) |

## Maintenance & Modifying Tools
- After editing any `.java` file in `zkm/` or `verify/`, rebuild the prebuilt JARs and run the built-in PII audit with:
  ```bash
  python scripts/build_jars.py
  ```
- Regression tests (synthetic only, zero real client binaries):
  - Packer: `python packer/tests/run_tests.py`
  - Vineflower: `cd deobf-vineflower && gradlew :test --tests org.jetbrains.java.decompiler.DeobfModeTest`
