# `jnirev` — Generic 3-Layer JNI Native Reverse-Engineering Toolkit

Offline, sandboxed toolkit for reversing any unpacked x86-64 Windows JNI native library (JNIC, antiLeak, NativeObfuscator, custom C/C++/Rust JNI) without ever executing untrusted target binaries on the host OS.

## Safety Model
- **Zero host execution**: Never calls `LoadLibrary`, `ctypes`, `subprocess`, or `java` on any target binary or JAR.
- **CPU-emulated sandbox**: Layer 1 runs target x86-64 instructions exclusively inside Unicorn Engine with synthetic memory maps, a fake 233-slot `JNIEnv*` / 8-slot `JavaVM*`, mock Win32/CRT stubs, and an interrupt hook (`UC_HOOK_INTR`) that immediately halts raw syscalls/interrupts.
- **No host filesystem/network side effects**: Mock Win32 APIs (`CreateFile*`, `ReadFile`, `VirtualQuery`, `CreateToolhelp32Snapshot`, `GetProcAddress`, etc.) operate strictly in emulated memory.

## Architecture (3 Layers)

1. **Layer 1 — [`jnirev_emu.py`](jnirev_emu.py) + [`jni_abi.py`](jni_abi.py)**
   - Loads any PE64 DLL + optional companion JAR into an offline Unicorn x86-64 HotSpot-compatible Mock JVM (`JniMockJvm`):
     - Full 233-slot `JNINativeInterface_` + 8-slot `JNIInvokeInterface_`.
     - Standard HotSpot ABI emulation: `jobject`/`jclass` oop handle pointers, `(offset << 2) | 2` instance `jfieldID`s, `JNIid*` static `jfieldID`s, compressed-oops/narrowKlass headers, array oop layouts, `JavaThread` `_pending_exception` prefix, and OpenJDK `gHotSpotVMStructs` exports.
     - Static PE `.pdata` (with `.text` fallback when `.pdata` is stripped/encrypted) Capstone detector for JNI wrapper thunks and lazy-cached `FindClass`/`Get*MethodID`/`Get*FieldID` getters.
     - Emulates `DllMain`, `JNI_OnLoad`, exported `Java_*` loaders (using `<clinit>` `(Class, int)` registration IDs parsed statically from the companion JAR), and every detected lazy cache getter — watching `.data`/`.bss` writes to capture global `jclass`/`jmethodID`/`jfieldID` tables automatically.
     - Static `RegisterNatives` (`call [reg+0x6b8]`) fallback for binaries whose `JNI_OnLoad` is VMProtected while per-class registration functions reside in `.text`.
     - Emits a universal `jni_session.json` and supports single-method Java-level JNI call tracing (`trace` subcommand).

2. **Layer 2 — [`jnirev_ida.py`](jnirev_ida.py) + [`jni_ida.h`](jni_ida.h)**
   - Consumes `jni_session.json` inside IDA Pro / `idalib` (`apply_session_in_ida`):
     - Imports standard JNI types (`jni_ida.h`).
     - Renames every detected JNI wrapper thunk (`JNI_THUNK_*`) and resolved lazy getter (`GET_CLS_*` / `GET_MID_*` / `GET_FID_*`).
     - Renames every discovered global JNI handle in `.data`/`.bss` (`g_CLS_*` / `g_MID_*` / `g_FID_*`).
     - Renames and applies exact `JNIEnv*` typed prototypes to every registered native method (`NAT_<Class>__<method>_<low16>`).
     - Batch-decompiles selected methods with Hex-Rays and extracts referenced `.rdata` IEEE-754 float/double constants.

3. **Layer 3 — [`jnirev_lift.py`](jnirev_lift.py)**
   - Generic Hex-Rays JNI-C → readable Java-syntax lifter:
     - Tracks `JNIEnv*` aliases, vtable locals, and cached JNI function pointers.
     - Strips JNI boilerplate (`ExceptionCheck` guards, `DeleteLocalRef`/`DeleteGlobalRef`, `Push/PopLocalFrame`, anti-hook guards).
     - Rewrites `Get/Set*Field`, `Call*Method*`, `NewObject*`, `NewStringUTF`, `IsInstanceOf`, `GetArrayLength`, and object-array indexing into Java expressions.
     - Auto-inlines `.rdata` `dbl_*` / `flt_*` constants directly from the PE binary.

## Usage

```bash
# Layer 1: Probe a DLL + companion JAR -> jni_session.json
bin/jnirev.bat probe <target.dll> --jar <target.jar> --out <session.json>
# (or: python jni/jnirev_emu.py probe <target.dll> --jar <target.jar> --out <session.json>)

# Optional flags for binaries needing decrypted string pools / lazy global harvesting:
#   --patch-file 0xRVA=<decrypted_pool.bin> --patch-hex 0xRVA=01 --trace-globals 60
#   --string-pool <decrypted_pool.bin> --no-dllmain

# Layer 1: Trace a single native method at Java/JNI level
bin/jnirev.bat trace <target.dll> --rva 0x12345 --desc "(I)V" --this-cls pkg/Foo --run-onload

# Layer 2: Inside IDA / idalib Python
#   import sys; sys.path.insert(0, "<deobf-tools>/jni")
#   import jnirev_ida
#   jnirev_ida.apply_session_in_ida("session.json", export_c_dir="out_c", max_decompile=50)

# Layer 3: Lift exported Hex-Rays .c files to Java-like pseudocode
bin/jnirev-lift.bat <out_c_dir> --session <session.json> --out <out_java_dir>
```
