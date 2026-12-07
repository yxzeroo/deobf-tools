# deobf-tools

A modular, offline, **safe-by-default** reverse-engineering toolkit for analyzing obfuscated JVM bytecode (Zelix KlassMaster / ZKM), decompiling hardened JARs cleanly, unpacking VMProtect-protected Windows x64 binaries, reversing JNI native libraries (JNIC, NativeObfuscator, custom C/C++/Rust JNI), and verifying rebuilt Java bytecode.

> **Safety Guarantee:** Every tool in this repository operates **purely statically** (ASM / `pefile` / Capstone) or inside **Unicorn Engine's software CPU sandbox**. Target JARs, EXEs, and DLLs are **never** loaded, defined, or executed on the host OS.

> **DMCA-Proof Backup Mirror:** [`https://deobf.su/yxzero/deobf-tools`](https://deobf.su/yxzero/deobf-tools) — **save / bookmark this URL** in case the GitHub mirror is ever taken down.

---

## Quick Start (`bin/`)

Prebuilt, self-contained JARs (with ASM 9.9 bundled) and unified CLI launchers live in [`bin/`](bin/):

| Launcher (`bin/`) | Prebuilt Artifact / Script | What it does |
|---|---|---|
| `bin/vmp-unpack.bat` | [`packer/vmp_unpack.py`](packer/vmp_unpack.py) | Safe Unicorn-sandboxed VMProtect 3.6–3.10.1 PE32+ unpacker, import/thunk rebuilder, and runnability auditor. |
| `bin/zkm.bat` | [`bin/zkm-deobf.jar`](bin/zkm-deobf.jar) | Pure-static ZKM deobfuscator (`rewrite`, `flow-clean`, `lambdas`, `jnic-bridge`, `cfg-polish`, `xor-strings`, `xor-nums`, `changelog`). |
| `bin/vineflower.bat` | [`bin/deobf-vineflower.jar`](bin/deobf-vineflower.jar) | Forked Vineflower 1.12.0 Java decompiler with `-dbf=1` deobfuscation fixes (enabled by default). |
| `bin/jnirev.bat` | [`jni/jnirev_emu.py`](jni/jnirev_emu.py) | Layer 1 offline Unicorn HotSpot-ABI Mock JVM for probing/tracing unpacked x64 JNI DLLs. |
| `bin/jnirev-lift.bat` | [`jni/jnirev_lift.py`](jni/jnirev_lift.py) | Layer 3 generic Hex-Rays JNI-C → readable Java-syntax lifter (pairs with [`jni/jnirev_ida.py`](jni/jnirev_ida.py) in IDA). |
| `bin/verify.bat` | [`bin/verify-tools.jar`](bin/verify-tools.jar) | Post-decompilation static bytecode/source verifiers (`boxing`, `supers`, `parity`). |

> On Linux/macOS (or directly via Java/Python on Windows), run `java -jar bin/<name>.jar ...` (JDK 21+) or `python <dir>/<script>.py ...`.

---

## Typical End-to-End Workflow

```bash
# 1. Unpack a VMProtect 3.6-3.10.1 Windows x64 EXE/DLL safely in Unicorn
bin/vmp-unpack.bat target.dll -o target.unpacked.dll --report unpack_report.json

# 2. Deobfuscate a ZKM-obfuscated JAR purely statically
bin/zkm.bat rewrite input.jar deobf.jar strings.txt report.txt - - libs.jar -
bin/zkm.bat lambdas deobf.jar deobf_clean.jar

# 3. Decompile the cleaned JAR with deobf-vineflower (-dbf=1 is default)
bin/vineflower.bat deobf_clean.jar out_src/

# 4. Probe an unpacked JNI native DLL + companion JAR -> session JSON -> IDA -> Java lifter
bin/jnirev.bat probe target.unpacked.dll --jar deobf_clean.jar --out jni_session.json
# (In IDA/idalib: jnirev_ida.apply_session_in_ida("jni_session.json", export_c_dir="out_c"))
bin/jnirev-lift.bat out_c/ --session jni_session.json --out out_lifted/

# 5. Audit decompiled/rebuilt Java bytecode against the original JAR
bin/verify.bat boxing build/classes
bin/verify.bat supers deobf_clean.jar out_src/
bin/verify.bat parity build/classes deobf_clean.jar com/example/Foo
```

---

## Repository Layout

```text
deobf-tools/
├── bin/                   # Prebuilt runnable fat JARs + unified CLI wrappers
├── lib/                   # Vendored ASM 9.9 JARs for offline rebuilds
├── scripts/               # Reproducible, PII-audited JAR build script (build_jars.py)
├── packer/                # Safe Unicorn VMProtect 3.6-3.10.1 unpacker & runnability auditor
├── zkm/                   # Pure-static ZKM deobfuscator & CFG/XOR/JNIC-bridge passes
├── deobf-vineflower/      # Forked Vineflower 1.12.0 decompiler source (branch: deobf)
├── jni/                   # 3-layer offline JNI native RE toolkit (Unicorn -> IDA -> Lifter)
├── verify/                # Static post-decompilation & rebuild bytecode verifiers
├── README.md              # Human overview & usage guide (this file)
└── AGENTS.md              # Agent-focused playbook, decision tree, and safety rules
```

### Component Documentation
- **VMProtect Unpacker**: [`packer/README.md`](packer/README.md)
- **ZKM Deobfuscator**: [`zkm/README.md`](zkm/README.md)
- **JNI Native RE Toolkit**: [`jni/README.md`](jni/README.md)
- **Post-Decompilation Verifiers**: [`verify/README.md`](verify/README.md)
- **Forked Vineflower Decompiler**: [`deobf-vineflower/README.md`](deobf-vineflower/README.md)

---

## Requirements

- **Java**: JDK 21+ (for `zkm-deobf.jar`, `verify-tools.jar`, and `deobf-vineflower.jar`; the `.bat` launchers auto-discover JDK 21+ or respect `JAVA_HOME` / `DEOBF_JAVA`).
- **Python**: Python 3.10+ with `unicorn`, `pefile`, and `capstone` (for `packer/` and `jni/`).
  ```bash
  pip install unicorn pefile capstone
  ```
- **Optional**: IDA Pro / `idalib` for Layer 2 of `jni/` ([`jni/jnirev_ida.py`](jni/jnirev_ida.py)).

## Rebuilding Prebuilt JARs

To rebuild `bin/zkm-deobf.jar`, `bin/verify-tools.jar`, and `bin/deobf-vineflower.jar` reproducibly (with normalized timestamps, clean manifests, and automated PII/path audit):

```bash
python scripts/build_jars.py
```

If you edit `deobf-vineflower/` sources, rebuild its JAR first (`cd deobf-vineflower && gradlew :jar`), then run `python scripts/build_jars.py` to repack and audit `bin/deobf-vineflower.jar`.
