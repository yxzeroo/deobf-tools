"""
Universal JVM JNI ABI specification, descriptor parser, JNI export demangler,
and static PE/x86-64 JNI wrapper-thunk detector.

Zero target-specific assumptions: implements the standard 233-slot
JNINativeInterface_ table (JNI 1.1 - 21) and 8-slot JNIInvokeInterface_ table.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

# Exact 233-slot JNINativeInterface_ table (index * 8 == byte offset on 64-bit)
JNI_ENV_SLOTS: List[str] = [
    "reserved0", "reserved1", "reserved2", "reserved3",
    "GetVersion", "DefineClass", "FindClass", "FromReflectedMethod",
    "FromReflectedField", "ToReflectedMethod", "GetSuperclass", "IsAssignableFrom",
    "ToReflectedField", "Throw", "ThrowNew", "ExceptionOccurred",
    "ExceptionDescribe", "ExceptionClear", "FatalError", "PushLocalFrame",
    "PopLocalFrame", "NewGlobalRef", "DeleteGlobalRef", "DeleteLocalRef",
    "IsSameObject", "NewLocalRef", "EnsureLocalCapacity", "AllocObject",
    "NewObject", "NewObjectV", "NewObjectA", "GetObjectClass",
    "IsInstanceOf", "GetMethodID",
    "CallObjectMethod", "CallObjectMethodV", "CallObjectMethodA",
    "CallBooleanMethod", "CallBooleanMethodV", "CallBooleanMethodA",
    "CallByteMethod", "CallByteMethodV", "CallByteMethodA",
    "CallCharMethod", "CallCharMethodV", "CallCharMethodA",
    "CallShortMethod", "CallShortMethodV", "CallShortMethodA",
    "CallIntMethod", "CallIntMethodV", "CallIntMethodA",
    "CallLongMethod", "CallLongMethodV", "CallLongMethodA",
    "CallFloatMethod", "CallFloatMethodV", "CallFloatMethodA",
    "CallDoubleMethod", "CallDoubleMethodV", "CallDoubleMethodA",
    "CallVoidMethod", "CallVoidMethodV", "CallVoidMethodA",
    "CallNonvirtualObjectMethod", "CallNonvirtualObjectMethodV", "CallNonvirtualObjectMethodA",
    "CallNonvirtualBooleanMethod", "CallNonvirtualBooleanMethodV", "CallNonvirtualBooleanMethodA",
    "CallNonvirtualByteMethod", "CallNonvirtualByteMethodV", "CallNonvirtualByteMethodA",
    "CallNonvirtualCharMethod", "CallNonvirtualCharMethodV", "CallNonvirtualCharMethodA",
    "CallNonvirtualShortMethod", "CallNonvirtualShortMethodV", "CallNonvirtualShortMethodA",
    "CallNonvirtualIntMethod", "CallNonvirtualIntMethodV", "CallNonvirtualIntMethodA",
    "CallNonvirtualLongMethod", "CallNonvirtualLongMethodV", "CallNonvirtualLongMethodA",
    "CallNonvirtualFloatMethod", "CallNonvirtualFloatMethodV", "CallNonvirtualFloatMethodA",
    "CallNonvirtualDoubleMethod", "CallNonvirtualDoubleMethodV", "CallNonvirtualDoubleMethodA",
    "CallNonvirtualVoidMethod", "CallNonvirtualVoidMethodV", "CallNonvirtualVoidMethodA",
    "GetFieldID",
    "GetObjectField", "GetBooleanField", "GetByteField", "GetCharField",
    "GetShortField", "GetIntField", "GetLongField", "GetFloatField", "GetDoubleField",
    "SetObjectField", "SetBooleanField", "SetByteField", "SetCharField",
    "SetShortField", "SetIntField", "SetLongField", "SetFloatField", "SetDoubleField",
    "GetStaticMethodID",
    "CallStaticObjectMethod", "CallStaticObjectMethodV", "CallStaticObjectMethodA",
    "CallStaticBooleanMethod", "CallStaticBooleanMethodV", "CallStaticBooleanMethodA",
    "CallStaticByteMethod", "CallStaticByteMethodV", "CallStaticByteMethodA",
    "CallStaticCharMethod", "CallStaticCharMethodV", "CallStaticCharMethodA",
    "CallStaticShortMethod", "CallStaticShortMethodV", "CallStaticShortMethodA",
    "CallStaticIntMethod", "CallStaticIntMethodV", "CallStaticIntMethodA",
    "CallStaticLongMethod", "CallStaticLongMethodV", "CallStaticLongMethodA",
    "CallStaticFloatMethod", "CallStaticFloatMethodV", "CallStaticFloatMethodA",
    "CallStaticDoubleMethod", "CallStaticDoubleMethodV", "CallStaticDoubleMethodA",
    "CallStaticVoidMethod", "CallStaticVoidMethodV", "CallStaticVoidMethodA",
    "GetStaticFieldID",
    "GetStaticObjectField", "GetStaticBooleanField", "GetStaticByteField", "GetStaticCharField",
    "GetStaticShortField", "GetStaticIntField", "GetStaticLongField", "GetStaticFloatField", "GetStaticDoubleField",
    "SetStaticObjectField", "SetStaticBooleanField", "SetStaticByteField", "SetStaticCharField",
    "SetStaticShortField", "SetStaticIntField", "SetStaticLongField", "SetStaticFloatField", "SetStaticDoubleField",
    "NewString", "GetStringLength", "GetStringChars", "ReleaseStringChars",
    "NewStringUTF", "GetStringUTFLength", "GetStringUTFChars", "ReleaseStringUTFChars",
    "GetArrayLength", "NewObjectArray", "GetObjectArrayElement", "SetObjectArrayElement",
    "NewBooleanArray", "NewByteArray", "NewCharArray", "NewShortArray",
    "NewIntArray", "NewLongArray", "NewFloatArray", "NewDoubleArray",
    "GetBooleanArrayElements", "GetByteArrayElements", "GetCharArrayElements", "GetShortArrayElements",
    "GetIntArrayElements", "GetLongArrayElements", "GetFloatArrayElements", "GetDoubleArrayElements",
    "ReleaseBooleanArrayElements", "ReleaseByteArrayElements", "ReleaseCharArrayElements", "ReleaseShortArrayElements",
    "ReleaseIntArrayElements", "ReleaseLongArrayElements", "ReleaseFloatArrayElements", "ReleaseDoubleArrayElements",
    "GetBooleanArrayRegion", "GetByteArrayRegion", "GetCharArrayRegion", "GetShortArrayRegion",
    "GetIntArrayRegion", "GetLongArrayRegion", "GetFloatArrayRegion", "GetDoubleArrayRegion",
    "SetBooleanArrayRegion", "SetByteArrayRegion", "SetCharArrayRegion", "SetShortArrayRegion",
    "SetIntArrayRegion", "SetLongArrayRegion", "SetFloatArrayRegion", "SetDoubleArrayRegion",
    "RegisterNatives", "UnregisterNatives",
    "MonitorEnter", "MonitorExit", "GetJavaVM",
    "GetStringRegion", "GetStringUTFRegion",
    "GetPrimitiveArrayCritical", "ReleasePrimitiveArrayCritical",
    "GetStringCritical", "ReleaseStringCritical",
    "NewWeakGlobalRef", "DeleteWeakGlobalRef", "ExceptionCheck",
    "NewDirectByteBuffer", "GetDirectBufferAddress", "GetDirectBufferCapacity",
    "GetObjectRefType", "GetModule", "IsVirtualThread",
]

JNI_SLOT_BY_NAME: Dict[str, int] = {name: i for i, name in enumerate(JNI_ENV_SLOTS)}
JNI_OFFSET_TO_NAME: Dict[int, str] = {i * 8: name for i, name in enumerate(JNI_ENV_SLOTS) if i >= 4}

# 8-slot JNIInvokeInterface_ (JavaVM*)
JAVA_VM_SLOTS: List[str] = [
    "reserved0", "reserved1", "reserved2",
    "DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread",
    "GetEnv", "AttachCurrentThreadAsDaemon",
]

JVM_TO_JNI_C: Dict[str, str] = {
    "V": "void",
    "Z": "jboolean",
    "B": "jbyte",
    "C": "jchar",
    "S": "jshort",
    "I": "jint",
    "J": "jlong",
    "F": "jfloat",
    "D": "jdouble",
}


def parse_method_desc(desc: str) -> Tuple[List[str], str]:
    """Parse a JVM method descriptor '(ILjava/lang/String;[D)Z' -> (['I', 'Ljava/lang/String;', '[D'], 'Z')."""
    if not desc or not desc.startswith("(") or ")" not in desc:
        return [], "V"
    end = desc.index(")")
    pstr = desc[1:end]
    ret = desc[end + 1:]
    params: List[str] = []
    i = 0
    n = len(pstr)
    while i < n:
        start = i
        while i < n and pstr[i] == "[":
            i += 1
        if i < n and pstr[i] == "L":
            semi = pstr.find(";", i)
            if semi < 0:
                break
            i = semi + 1
        else:
            i += 1
        params.append(pstr[start:i])
    return params, ret


def jvm_type_to_jni_c(t: str) -> str:
    if t in JVM_TO_JNI_C:
        return JVM_TO_JNI_C[t]
    if t == "Ljava/lang/String;":
        return "jstring"
    if t == "Ljava/lang/Class;":
        return "jclass"
    if t == "Ljava/lang/Throwable;":
        return "jthrowable"
    if t.startswith("["):
        return {
            "[Z": "jbooleanArray", "[B": "jbyteArray", "[C": "jcharArray",
            "[S": "jshortArray", "[I": "jintArray", "[J": "jlongArray",
            "[F": "jfloatArray", "[D": "jdoubleArray",
        }.get(t, "jobjectArray")
    return "jobject"


def jvm_type_to_java(t: str) -> str:
    dims = 0
    while t.startswith("["):
        dims += 1
        t = t[1:]
    base = {
        "V": "void", "Z": "boolean", "B": "byte", "C": "char",
        "S": "short", "I": "int", "J": "long", "F": "float", "D": "double",
    }.get(t)
    if base is None:
        if t.startswith("L") and t.endswith(";"):
            base = t[1:-1].replace("/", ".")
            if base.startswith("java.lang.") and base.count(".") == 2:
                base = base[10:]
        else:
            base = t
    return base + "[]" * dims


def make_ida_prototype(c_func_name: str, desc: str, is_static: bool = False) -> str:
    """Build a valid Hex-Rays C prototype for a JNI native method."""
    params, ret = parse_method_desc(desc)
    ret_c = jvm_type_to_jni_c(ret)
    c_params = ["JNIEnv *env", "jclass cls" if is_static else "jobject thiz"]
    for idx, pt in enumerate(params):
        c_params.append(f"{jvm_type_to_jni_c(pt)} arg{idx}")
    return f"{ret_c} __fastcall {c_func_name}({', '.join(c_params)})"


def demangle_jni_export(export_name: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """
    Demangle standard JNI export name 'Java_pkg_Class_method[__sig]' -> (class_internal, method_name, overload_sig).
    Handles standard JNI escapes (_1 -> '_', _2 -> ';', _3 -> '[', _0xxxx -> unicode char).
    """
    if not export_name.startswith("Java_"):
        return None
    rest = export_name[5:]
    sig = None
    if "__" in rest:
        # Careful: _00024 starts with _0, not __, whereas double-underscore separates overload sig
        # Only split on '__' not followed by '0' (Wait: JNIC uses __00024jnicLoader where _ is separator + _00024 is '$')!
        pass

    def unescape_part(s: str) -> str:
        out = []
        i = 0
        while i < len(s):
            if s[i] == "_" and i + 1 < len(s):
                nxt = s[i + 1]
                if nxt == "1":
                    out.append("_"); i += 2; continue
                if nxt == "2":
                    out.append(";"); i += 2; continue
                if nxt == "3":
                    out.append("["); i += 2; continue
                if nxt == "0" and i + 6 <= len(s):
                    hx = s[i + 2:i + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hx):
                        out.append(chr(int(hx, 16))); i += 6; continue
            out.append(s[i]); i += 1
        return "".join(out)

    # Split on single '_' that is NOT part of an escape (_0xxxx, _1, _2, _3)
    tokens: List[str] = []
    cur: List[str] = []
    i = 0
    n = len(rest)
    while i < n:
        if rest[i] == "_":
            # Check if escape
            if i + 1 < n and rest[i + 1] in ("1", "2", "3"):
                cur.append(rest[i:i + 2]); i += 2; continue
            if i + 6 <= n and rest[i + 1] == "0" and all(c in "0123456789abcdefABCDEF" for c in rest[i + 2:i + 6]):
                cur.append(rest[i:i + 6]); i += 6; continue
            # Check for '__' overload separator (not followed by escape starting at second '_')
            if i + 1 < n and rest[i + 1] == "_":
                # If followed by 0xxxx (e.g. __00024jnicLoader), first '_' is token sep and '_00024' is '$' of method name!
                if i + 7 <= n and rest[i + 2] == "0" and all(c in "0123456789abcdefABCDEF" for c in rest[i + 3:i + 7]):
                    tokens.append("".join(cur)); cur = []; i += 1; continue
                # Otherwise genuine overload separator
                tokens.append("".join(cur)); cur = []
                sig = unescape_part(rest[i + 2:])
                break
            tokens.append("".join(cur)); cur = []; i += 1; continue
        cur.append(rest[i]); i += 1
    if cur:
        tokens.append("".join(cur))
    if len(tokens) < 2:
        return None
    cls = "/".join(unescape_part(t) for t in tokens[:-1])
    meth = unescape_part(tokens[-1])
    return cls, meth, sig


def detect_jni_thunks_in_pe(dll_path: str, max_func_size: int = 384) -> Dict[str, dict]:
    """
    Universal static x86-64 JNI wrapper-thunk detector using PE .pdata + Capstone.
    Finds every small function that loads env->functions (first arg rcx: `mov reg, [rcx]`)
    and calls/jumps to a fixed JNINativeInterface_ vtable offset (`[reg + off]`).
    Works on JNIC fast-thunks, antiLeak wrappers, NativeObfuscator helpers, etc. with ZERO hardcoding!
    """
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    pe = pefile.PE(dll_path, fast_load=True)
    img_base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False

    # Collect function ranges from PE DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] (generic: works even if .pdata is renamed!)
    func_ranges: List[Tuple[int, int]] = []
    sec_map = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, len(s.get_data())), s.get_data()) for s in pe.sections]

    def read_rva(rva: int, size: int) -> Optional[bytes]:
        for s_start, s_end, s_data in sec_map:
            if s_start <= rva and rva + size <= s_end:
                o = rva - s_start
                if o + size <= len(s_data):
                    return s_data[o:o + size]
        return None

    exc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 3 else None
    pdata_raw = None
    if exc_dir and exc_dir.VirtualAddress and exc_dir.Size:
        pdata_raw = read_rva(exc_dir.VirtualAddress, exc_dir.Size)
    if pdata_raw is None:
        for sec in pe.sections:
            if sec.Name.rstrip(b"\x00").decode("latin1", "replace") == ".pdata":
                pdata_raw = sec.get_data()
                break
    if pdata_raw:
        for off in range(0, len(pdata_raw) - 11, 12):
            b_rva, e_rva, _ = struct.unpack_from("<III", pdata_raw, off)
            if b_rva == 0 or e_rva <= b_rva:
                continue
            if e_rva - b_rva <= max_func_size:
                func_ranges.append((b_rva, e_rva))

    # Pattern regexes on Intel disassembly
    re_load_vtable = re.compile(r"mov\s+(r\w+),\s*qword ptr \[(rcx|r\w+)\]$")
    re_load_fn = re.compile(r"mov\s+(r\w+),\s*qword ptr \[(r\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]$")
    re_call_slot = re.compile(r"(call|jmp)\s+qword ptr \[(r\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\]$")
    re_call_reg = re.compile(r"(call|jmp)\s+(r\w+)$")
    re_mov_reg = re.compile(r"mov\s+(r\w+),\s*(rcx|r\w+)$")

    def classify_candidate(b_rva: int, code: bytes, check_ret_bounds: bool = False) -> Optional[dict]:
        va = img_base + b_rva
        env_regs = {"rcx"}
        vtable_regs = set()
        fn_regs: Dict[str, int] = {}
        found_slot = None
        is_tail = False
        extra_calls = 0
        saw_ret = False
        ins_after_call = 0
        total_bytes = 0

        for ins in md.disasm(code, va):
            mnem = ins.mnemonic
            ops = ins.op_str
            full = f"{mnem} {ops}".strip()
            total_bytes = (ins.address + ins.size) - va

            if found_slot is not None:
                if mnem == "ret":
                    saw_ret = True
                    break
                if mnem in ("call", "int3"):
                    return None
                ins_after_call += 1
                if ins_after_call > 8:
                    return None
                continue

            m_mv = re_mov_reg.match(full)
            if m_mv and m_mv.group(2) in env_regs:
                env_regs.add(m_mv.group(1))
                continue

            m_lv = re_load_vtable.match(full)
            if m_lv and m_lv.group(2) in env_regs:
                vtable_regs.add(m_lv.group(1))
                continue

            m_lf = re_load_fn.match(full)
            if m_lf and m_lf.group(2) in vtable_regs:
                slot_off = int(m_lf.group(3), 0)
                if slot_off in JNI_OFFSET_TO_NAME:
                    fn_regs[m_lf.group(1)] = slot_off
                continue

            m_cs = re_call_slot.match(full)
            if m_cs and m_cs.group(2) in vtable_regs:
                slot_off = int(m_cs.group(3), 0)
                if slot_off in JNI_OFFSET_TO_NAME:
                    found_slot = (slot_off // 8, JNI_OFFSET_TO_NAME[slot_off])
                    is_tail = (m_cs.group(1) == "jmp")
                    if is_tail:
                        saw_ret = True
                        break
                    if not check_ret_bounds:
                        break
                continue

            m_cr = re_call_reg.match(full)
            if m_cr and m_cr.group(2) in fn_regs:
                slot_off = fn_regs[m_cr.group(2)]
                found_slot = (slot_off // 8, JNI_OFFSET_TO_NAME[slot_off])
                is_tail = (m_cr.group(1) == "jmp")
                if is_tail:
                    saw_ret = True
                    break
                if not check_ret_bounds:
                    break
                continue

            if mnem == "call":
                extra_calls += 1
                if extra_calls > 1:
                    return None
            elif mnem == "int3":
                return None
            elif mnem == "ret" and check_ret_bounds:
                return None

        if found_slot and extra_calls <= 1 and (not check_ret_bounds or saw_ret):
            slot_idx, slot_name = found_slot
            # Distinguish generic JNI pass-through wrappers from lazy-cached class/method/field getters!
            if slot_name in ("FindClass", "GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
                kind = "lazy_cache_getter"
            elif len(code) <= 128:
                kind = "tail_thunk" if is_tail else "wrapper_thunk"
            else:
                return None
            return {
                "va": hex(va),
                "rva": hex(b_rva),
                "size": total_bytes if check_ret_bounds else len(code),
                "slot": slot_idx,
                "jni_name": slot_name,
                "kind": kind,
            }
        return None

    thunks: Dict[str, dict] = {}
    for b_rva, e_rva in func_ranges:
        code = read_rva(b_rva, e_rva - b_rva)
        if not code:
            continue
        info = classify_candidate(b_rva, code, check_ret_bounds=False)
        if info:
            thunks[info["va"]] = info

    # Fallback: if PE has no valid .pdata (e.g. packed/rebuilt DLLs), scan 16-byte aligned
    # executable code blocks with strict epilogue validation (must end in `ret` or tail-`jmp` within <= 64 bytes!)
    if not func_ranges or len(thunks) == 0:
        for sec in pe.sections:
            if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                continue
            data = sec.get_data()[:16 * 1024 * 1024]
            base_rva = sec.VirtualAddress
            for off in range(0, len(data) - 16, 16):
                if off > 0 and data[off - 1] not in (0xCC, 0x90, 0xC3, 0x00):
                    continue
                if data[off] in (0xCC, 0x00):
                    continue
                chunk = data[off:off + 64]
                if b"\xff" not in chunk[:48]:
                    continue
                info = classify_candidate(base_rva + off, chunk, check_ret_bounds=True)
                if info:
                    thunks[info["va"]] = info

    return thunks


def scan_jar_natives(jar_path: str) -> Dict[str, List[dict]]:
    """Fast pure-Python scanner listing all ACC_NATIVE methods in any JAR."""
    import zipfile
    out: Dict[str, List[dict]] = {}
    with zipfile.ZipFile(jar_path) as zf:
        for entry in zf.namelist():
            if not entry.endswith(".class"):
                continue
            data = zf.read(entry)
            try:
                pos = 8
                cp_count = struct.unpack_from(">H", data, pos)[0]; pos += 2
                cp: List[Optional[str]] = [None] * cp_count
                i = 1
                while i < cp_count:
                    tag = data[pos]; pos += 1
                    if tag == 1:
                        ln = struct.unpack_from(">H", data, pos)[0]; pos += 2
                        cp[i] = data[pos:pos + ln].decode("utf-8", "replace"); pos += ln
                    elif tag in (3, 4, 9, 10, 11, 12, 17, 18): pos += 4
                    elif tag in (5, 6): pos += 8; i += 1
                    elif tag in (7, 8, 16, 19, 20): pos += 2
                    elif tag == 15: pos += 3
                    else: break
                    i += 1
                pos += 6
                ic = struct.unpack_from(">H", data, pos)[0]; pos += 2 + 2 * ic
                fc = struct.unpack_from(">H", data, pos)[0]; pos += 2
                for _ in range(fc):
                    ac = struct.unpack_from(">H", data, pos + 6)[0]; pos += 8
                    for _ in range(ac):
                        aln = struct.unpack_from(">I", data, pos + 2)[0]; pos += 6 + aln
                mc = struct.unpack_from(">H", data, pos)[0]; pos += 2
                cls_name = entry[:-6]
                for _ in range(mc):
                    acc, ni, di, ac = struct.unpack_from(">HHHH", data, pos); pos += 8
                    if acc & 0x0100:
                        out.setdefault(cls_name, []).append({
                            "name": cp[ni] or "",
                            "desc": cp[di] or "",
                            "static": bool(acc & 0x0008),
                        })
                    for _ in range(ac):
                        aln = struct.unpack_from(">I", data, pos + 2)[0]; pos += 6 + aln
            except Exception:
                continue
    return out


def scan_clinit_loader_ids(jar_path: str) -> Dict[str, List[Tuple[str, int]]]:
    """
    Generic bytecode scanner for `<clinit>` native-loader registration calls across any JAR:
      - `Loader.init(MyClass.class, int classId)`
      - `Loader.registerNativesForClass(int classId, MyClass.class)`
      - `Loader.registerNativesForClass(int classId)`
    Returns `{ 'owner.method(desc)': [(class_internal, class_id), ...] }`.
    """
    import zipfile
    results: Dict[str, List[Tuple[str, int]]] = {}
    with zipfile.ZipFile(jar_path) as zf:
        for entry in zf.namelist():
            if not entry.endswith(".class"):
                continue
            data = zf.read(entry)
            try:
                pos = 8
                cp_count = struct.unpack_from(">H", data, pos)[0]; pos += 2
                cp: List[Any] = [None] * cp_count
                i = 1
                while i < cp_count:
                    tag = data[pos]; pos += 1
                    if tag == 1:
                        ln = struct.unpack_from(">H", data, pos)[0]; pos += 2
                        cp[i] = ("utf8", data[pos:pos + ln].decode("utf-8", "replace")); pos += ln
                    elif tag == 3:
                        cp[i] = ("int", struct.unpack_from(">i", data, pos)[0]); pos += 4
                    elif tag == 4:
                        pos += 4
                    elif tag in (5, 6):
                        pos += 8; i += 1
                    elif tag in (7, 8, 16, 19, 20):
                        cp[i] = (tag, struct.unpack_from(">H", data, pos)[0]); pos += 2
                    elif tag in (9, 10, 11, 12):
                        cp[i] = (tag, struct.unpack_from(">HH", data, pos)); pos += 4
                    elif tag in (17, 18):
                        pos += 4
                    elif tag == 15:
                        pos += 3
                    else:
                        break
                    i += 1
                pos += 6
                ic = struct.unpack_from(">H", data, pos)[0]; pos += 2 + 2 * ic
                fc = struct.unpack_from(">H", data, pos)[0]; pos += 2
                for _ in range(fc):
                    ac = struct.unpack_from(">H", data, pos + 6)[0]; pos += 8
                    for _ in range(ac):
                        aln = struct.unpack_from(">I", data, pos + 2)[0]; pos += 6 + aln
                mc = struct.unpack_from(">H", data, pos)[0]; pos += 2
                cls_name = entry[:-6]
                for _ in range(mc):
                    acc, ni, di, ac = struct.unpack_from(">HHHH", data, pos); pos += 8
                    mname = cp[ni][1] if (ni < cp_count and cp[ni]) else ""
                    code_bytes = None
                    for _ in range(ac):
                        ani = struct.unpack_from(">H", data, pos)[0]
                        aln = struct.unpack_from(">I", data, pos + 2)[0]
                        aname = cp[ani][1] if (ani < cp_count and cp[ani]) else ""
                        if mname == "<clinit>" and aname == "Code":
                            clen = struct.unpack_from(">I", data, pos + 10)[0]
                            code_bytes = data[pos + 14:pos + 14 + clen]
                        pos += 6 + aln
                    if code_bytes:
                        p = 0; last_int = None; n = len(code_bytes)
                        while p < n:
                            op = code_bytes[p]
                            if 0x02 <= op <= 0x08:
                                last_int = op - 0x03; p += 1
                            elif op == 0x10:
                                last_int = struct.unpack_from(">b", code_bytes, p + 1)[0]; p += 2
                            elif op == 0x11:
                                last_int = struct.unpack_from(">h", code_bytes, p + 1)[0]; p += 3
                            elif op == 0x12:
                                cidx = code_bytes[p + 1]
                                if cidx < cp_count and cp[cidx] and cp[cidx][0] == "int":
                                    last_int = cp[cidx][1]
                                p += 2
                            elif op == 0x13:
                                cidx = struct.unpack_from(">H", code_bytes, p + 1)[0]
                                if cidx < cp_count and cp[cidx] and cp[cidx][0] == "int":
                                    last_int = cp[cidx][1]
                                p += 3
                            elif op == 0xB8:
                                midx = struct.unpack_from(">H", code_bytes, p + 1)[0]
                                if midx < cp_count and cp[midx] and cp[midx][0] == 10:
                                    ci, nti = cp[midx][1]
                                    owner = cp[cp[ci][1]][1]
                                    mn_i, md_i = cp[nti][1]
                                    mn, md_s = cp[mn_i][1], cp[md_i][1]
                                    if md_s in ("(Ljava/lang/Class;I)V", "(ILjava/lang/Class;)V", "(I)V") and last_int is not None:
                                        results.setdefault(f"{owner}.{mn}{md_s}", []).append((cls_name, last_int))
                                p += 3
                            elif op in (0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xBB, 0xBD, 0xC0, 0xC1, 0x14,
                                        0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2, 0xA3,
                                        0xA4, 0xA5, 0xA6, 0xA7, 0xC6, 0xC7, 0x84):
                                p += 3
                            elif op in (0xB9, 0xBA, 0xC8, 0xC9):
                                p += 5
                            elif op == 0xC5:
                                p += 4
                            elif op in (0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xBC):
                                p += 2
                            elif op in (0xAA, 0xAB):
                                break
                            else:
                                p += 1
            except Exception:
                continue
    return results


def scan_static_registernatives(
    dll_path: str,
    jar_natives: Optional[Dict[str, List[dict]]] = None,
    string_pool: Optional[bytes] = None,
) -> List[dict]:
    """
    Universal static fallback for binaries whose `JNI_OnLoad` / loader dispatch is
    VMProtected (e.g. antiLeak + VMProtect) while the per-class `RegisterNatives`
    stack-builders live in normal `.text`.

    Scans executable sections for `call qword ptr [reg + 0x6b8]` (JNINativeInterface_::RegisterNatives),
    recovers the stack-constructed `JNINativeMethod[count]` (`lea r8, [rbp+base]`, `mov r9d, count`,
    and every `lea rax, [rip+disp]` fnPtr + optional string-pool offset stored into `[rbp+off]`),
    and matches each method table against `jar_natives` by `(name, desc)` fingerprint!
    """
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    pe = pefile.PE(dll_path, fast_load=True)
    img_base = pe.OPTIONAL_HEADER.ImageBase
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False

    def read_z(buf: Optional[bytes], off: int) -> str:
        if buf and 0 <= off < len(buf):
            end = buf.find(0, off)
            if end >= 0:
                return buf[off:end].decode("utf-8", "replace")
        return ""

    fp_to_cls: Dict[frozenset, List[str]] = {}
    if jar_natives:
        for cls, mlist in jar_natives.items():
            fp = frozenset((m["name"], m["desc"]) for m in mlist)
            fp_to_cls.setdefault(fp, []).append(cls)

    recovered: List[dict] = []
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        data = sec.get_data()
        base_rva = sec.VirtualAddress
        sec_end_rva = base_rva + len(data)
        rn_offsets = [m.start() for m in re.finditer(rb"\xff[\x90-\x97]\xb8\x06\x00\x00", data)]
        for idx, off in enumerate(rn_offsets):
            rva = base_rva + off
            tail_start = max(0, off - 32)
            tail = list(md.disasm(data[tail_start:off + 6], img_base + base_rva + tail_start))
            base_off = None
            cnt = None
            for ins in tail:
                if ins.mnemonic == "lea" and ins.op_str.startswith("r8, [rbp"):
                    m = re.search(r"rbp\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)", ins.op_str)
                    base_off = (int(m.group(2), 0) * (-1 if m.group(1) == "-" else 1)) if m else 0
                elif ins.mnemonic == "mov" and ins.op_str.startswith("r9d,"):
                    try:
                        cnt = int(ins.op_str.split(",")[1].strip(), 0)
                    except ValueError:
                        pass
            if cnt is None or cnt <= 0 or cnt > 256 or base_off is None:
                continue

            # Walk back enough bytes to cover all `cnt` stack-copied JNINativeMethod entries;
            # align disassembly start to a known clean `mov rcx, [rip+...]` / `lea rax, [rip+...]` opcode!
            win_len = min(off, max(0x800, cnt * 0x280))
            raw_start = off - win_len
            # Resync to first `48 8b 0d` or `48 8d 05` inside first 64 bytes so Capstone starts on an instruction boundary
            for align_d in range(0, min(64, win_len - 4)):
                if data[raw_start + align_d:raw_start + align_d + 3] in (b"\x48\x8b\x0d", b"\x48\x8d\x05"):
                    raw_start += align_d
                    break

            last_rcx_off: Optional[int] = None
            last_r8_str: Optional[str] = None
            last_rax_fn: Optional[int] = None
            slots: Dict[int, Tuple[str, Any]] = {}
            for ins in md.disasm(data[raw_start:off], img_base + base_rva + raw_start):
                if ins.mnemonic == "mov" and ins.op_str.startswith("rcx, qword ptr [rip +"):
                    last_rcx_off = 0
                elif ins.mnemonic == "add" and ins.op_str.startswith("rcx,"):
                    try:
                        last_rcx_off = int(ins.op_str.split(",")[1].strip(), 0)
                    except ValueError:
                        pass
                elif (ins.mnemonic == "lea" and ins.op_str.startswith("r8, [rsp")) or (ins.mnemonic == "mov" and ins.op_str == "r8, rdx"):
                    if last_rcx_off is not None and string_pool is not None:
                        last_r8_str = read_z(string_pool, last_rcx_off)
                elif ins.mnemonic == "lea" and ins.op_str.startswith("rax, [rip"):
                    m = re.search(r"rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)", ins.op_str)
                    if m:
                        disp = int(m.group(2), 0) * (-1 if m.group(1) == "-" else 1)
                        tgt = (ins.address + ins.size + disp) - img_base
                        if base_rva <= tgt < sec_end_rva:
                            last_rax_fn = tgt
                elif ins.mnemonic == "mov" and ins.op_str.startswith("qword ptr [rbp"):
                    m = re.match(r"qword ptr \[rbp(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\],\s*(\w+)$", ins.op_str)
                    if m:
                        so = 0
                        if m.group(2):
                            so = int(m.group(2), 0) * (-1 if m.group(1) == "-" else 1)
                        reg = m.group(3)
                        if reg == "r8" and last_r8_str is not None:
                            slots[so] = ("str", last_r8_str)
                        elif reg == "rax" and last_rax_fn is not None:
                            slots[so] = ("fn", last_rax_fn)

            entries: List[Tuple[str, str, int]] = []
            for k in range(cnt):
                o = base_off + k * 24
                nm = slots.get(o, ("", f"nat_{k}"))[1]
                sg = slots.get(o + 8, ("", "()V"))[1]
                fn = slots.get(o + 16, ("", 0))[1]
                if isinstance(fn, int) and fn:
                    entries.append((str(nm), str(sg), fn))
            if not entries:
                continue

            cls_name = f"regsite_{hex(rva)}"
            if jar_natives:
                fp = frozenset((nm, sg) for nm, sg, _ in entries)
                if fp in fp_to_cls and fp_to_cls[fp]:
                    cls_name = fp_to_cls[fp][0]
                else:
                    best_c, best_sc = None, 0
                    for c, mlist in jar_natives.items():
                        jset = {(m["name"], m["desc"]) for m in mlist}
                        sc = len(jset & fp)
                        if sc > best_sc and len(mlist) == cnt:
                            best_sc, best_c = sc, c
                    if best_c and best_sc > 0:
                        cls_name = best_c

            for nm, sg, fn in entries:
                is_st = False
                if jar_natives:
                    for jm in jar_natives.get(cls_name, []):
                        if jm["name"] == nm and jm["desc"] == sg:
                            is_st = jm["static"]
                            break
                recovered.append({
                    "class": cls_name,
                    "name": nm,
                    "desc": sg,
                    "va": hex(img_base + fn),
                    "rva": hex(fn),
                    "static": is_st,
                    "via": "static_registernatives_scan",
                })
    return recovered
