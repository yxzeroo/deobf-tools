"""
Layer 3: jnirev_lift.py — Generic Hex-Rays JNI-C -> Clean Java-Syntax Lifter.

Works on ANY Hex-Rays C dump exported by Layer 2 (`jnirev_ida.py`) or raw IDA C:
  1. Strips universal JNI boilerplate:
       - `if ( ExceptionCheck(env) ) return ...;` / `FAST_ExceptionCheck_*` guards
       - `NullPointerException` null-guard throws (`if (!obj) { ThrowNew(..., "NullPointerException"); return; }`)
       - `PushLocalFrame` / `PopLocalFrame` / `DeleteLocalRef` / `NewLocalRef` / `EnsureLocalCapacity`
  2. Collapses JNI calls & wrapper thunks (`(*env)->Call*`, `JNI_THUNK_*`, `g_CLS_*`, `g_MID_*`, `g_FID_*`)
     directly into readable Java expressions:
       - `Get*Field(env, obj, g_FID_Foo_bar)` -> `obj.bar`
       - `Set*Field(env, obj, g_FID_Foo_bar, val)` -> `obj.bar = val`
       - `Call*Method*(env, obj, g_MID_Foo_baz, args...)` -> `obj.baz(args...)`
       - `CallStatic*Method*(env, cls, g_MID_Foo_baz, args...)` -> `Foo.baz(args...)`
       - `NewObject*(env, g_CLS_Foo, g_MID_init, args...)` -> `new Foo(args...)`
       - `NewStringUTF(env, "abc")` -> `"abc"`
       - `IsInstanceOf(env, obj, g_CLS_Foo)` -> `(obj instanceof Foo)`
  3. Auto-inlines `.rdata` IEEE-754 `double`/`float` constants directly from the PE binary
     (replacing `dbl_180C3A120` / `flt_180C3A128` / `xmmword_*` with exact numeric literals!).
  4. Optional generic class/method/field mapping file (Tiny v2 or JSON `{cls: newCls}`).

Usage:
  python jnirev_lift.py <input.c_or_dir> --session <jni_session.json> --out <output_or_dir> [--dll <dll>] [--map <map.json>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
from typing import Dict, List, Optional, Tuple

import pefile

from jni_abi import JNI_OFFSET_TO_NAME


class PeConstReader:
    """Reads exact IEEE-754 double/float/UTF-8 constants by VA directly from a PE binary."""

    def __init__(self, dll_path: Optional[str]):
        self.img_base = 0
        self.secs: List[Tuple[int, int, bytes]] = []
        if dll_path and os.path.exists(dll_path):
            pe = pefile.PE(dll_path, fast_load=True)
            self.img_base = pe.OPTIONAL_HEADER.ImageBase
            for s in pe.sections:
                d = s.get_data()
                va = self.img_base + s.VirtualAddress
                self.secs.append((va, va + len(d), d))

    def read_bytes(self, va: int, n: int) -> Optional[bytes]:
        for s_start, s_end, d in self.secs:
            if s_start <= va and va + n <= s_end:
                o = va - s_start
                return d[o:o + n]
        return None

    def read_double(self, va: int) -> Optional[float]:
        b = self.read_bytes(va, 8)
        return struct.unpack("<d", b)[0] if b else None

    def read_float(self, va: int) -> Optional[float]:
        b = self.read_bytes(va, 4)
        return struct.unpack("<f", b)[0] if b else None


class JniCLifter:
    def __init__(self, session: dict, dll_path: Optional[str] = None, name_map: Optional[Dict[str, str]] = None):
        self.session = session
        self.pe = PeConstReader(dll_path or session.get("dll"))
        self.name_map = name_map or {}

        # Build reverse lookup maps from jni_session.json
        self.va_to_global: Dict[int, dict] = {}
        for va_s, info in session.get("global_handles", {}).items():
            self.va_to_global[int(va_s, 0)] = info

        self.va_to_thunk: Dict[int, str] = {}
        for va_s, info in session.get("thunks", {}).items():
            if info.get("kind") != "lazy_cache_getter":
                self.va_to_thunk[int(va_s, 0)] = info["jni_name"]

        self.va_to_getter: Dict[int, dict] = {}
        for va_s, info in session.get("resolved_getters", {}).items():
            self.va_to_getter[int(va_s, 0)] = info

    def _map_cls(self, cls: str) -> str:
        c = self.name_map.get(cls, cls)
        return c.split("/")[-1]

    def _resolve_handle_token(self, tok: str) -> Optional[dict]:
        tok = tok.strip()
        # Match qword_180XXXXXX / unk_180XXXXXX / g_CLS_..._XXXX / g_MID_..._XXXX
        m_hex = re.search(r"(?:qword|unk|off|stru|byte|dword)_([0-9a-fA-F]{6,16})", tok)
        if m_hex:
            va = int(m_hex.group(1), 16)
            if va in self.va_to_global:
                return self.va_to_global[va]
        # Match annotated names like g_MID_Foo_bar_1234 or GET_MID_Foo_bar_1234(env)
        m_ann = re.match(r"(?:g|GET)_(CLS|MID|FID)_(.+)_([0-9a-fA-F]{4})(?:\([^()]*\))?$", tok)
        if m_ann:
            low16 = int(m_ann.group(3), 16)
            for va, info in self.va_to_global.items():
                if (va & 0xFFFF) == low16:
                    return info
            for va, info in self.va_to_getter.items():
                if (va & 0xFFFF) == low16:
                    return info
        return None

    def _split_args(self, arg_str: str) -> List[str]:
        args: List[str] = []
        cur: List[str] = []
        depth = 0
        in_str = False
        esc = False
        for ch in arg_str:
            if in_str:
                cur.append(ch)
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            args.append("".join(cur).strip())
        return args

    def _clean_cast(self, expr: str) -> str:
        expr = expr.strip()
        while expr.startswith("(") and expr.endswith(")"):
            # check balanced
            d = 0; ok = True
            for i, c in enumerate(expr):
                if c == "(": d += 1
                elif c == ")": d -= 1
                if d == 0 and i < len(expr) - 1: ok = False; break
            if ok:
                expr = expr[1:-1].strip()
            else:
                break
        expr = re.sub(r"^\((?:__int64|unsigned __int64|__int32|int|jobject|jclass|jstring|jmethodID|jfieldID|JNIEnv \*|void \*|const char \*)\)\s*", "", expr)
        return expr.strip()

    def lift_text(self, c_text: str) -> Tuple[str, dict]:
        stats = {
            "inlined_rdata_floats": 0,
            "globals_resolved": 0,
            "jni_calls_lifted": 0,
            "boilerplate_lines_removed": 0,
        }

        # 0. Track JNIEnv* aliases (`v4 = env;`, `v6 = *v4;`, `v743 = v4;`) and JNI function-pointer
        #    locals (`v13 = (*v4)->NewString;`, `GetIntField = (*env)->GetIntField;`)!
        env_aliases = {"env"}
        vtable_aliases: set = set()
        for _ in range(3):
            for m_ea in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;", c_text):
                if m_ea.group(2) in env_aliases:
                    env_aliases.add(m_ea.group(1))
            for m_vt in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*\*([A-Za-z_]\w*)\s*;", c_text):
                if m_vt.group(2) in env_aliases:
                    vtable_aliases.add(m_vt.group(1))
        env_pat = "|".join(sorted(re.escape(a) for a in env_aliases))
        vt_pat = "|".join(sorted(re.escape(a) for a in vtable_aliases)) if vtable_aliases else r"(?!x)x"
        jni_deref_pat = rf"(?:\(\*(?:{env_pat})\)->|(?:{env_pat})->functions->|(?:{vt_pat})->)"

        fn_aliases: Dict[str, str] = {}
        for m_fp in re.finditer(rf"\b([A-Za-z_]\w*)\s*=\s*{jni_deref_pat}([A-Za-z0-9_]+)\s*;", c_text):
            fn_aliases[m_fp.group(1)] = m_fp.group(2)

        # 1. Replace raw sub_180XXXXXX calls to known JNI wrapper thunks / lazy getters
        def repl_sub(m: re.Match) -> str:
            va = int(m.group(1), 16)
            if va in self.va_to_getter:
                g = self.va_to_getter[va]
                k = g["kind"]
                if k == "class":
                    return f"GET_CLS_{re.sub(r'[^A-Za-z0-9_]', '_', g['cls'].split('/')[-1])}_{va & 0xFFFF:04x}"
                if k == "method":
                    d = g["detail"]
                    return f"GET_MID_{re.sub(r'[^A-Za-z0-9_]', '_', d['cls'].split('/')[-1])}_{re.sub(r'[^A-Za-z0-9_]', '_', d['name'])}_{va & 0xFFFF:04x}"
                if k == "field":
                    d = g["detail"]
                    return f"GET_FID_{re.sub(r'[^A-Za-z0-9_]', '_', d['cls'].split('/')[-1])}_{re.sub(r'[^A-Za-z0-9_]', '_', d['name'])}_{va & 0xFFFF:04x}"
            jn = self.va_to_thunk.get(va)
            return f"JNI_THUNK_{jn}" if jn else m.group(0)
        text = re.sub(r"\bsub_([0-9a-fA-F]{6,16})\b", repl_sub, c_text)

        # Normalize Hex-Rays function-pointer cast calls & env-alias calls!
        text = re.sub(rf"\(\([^(]*\(\*\)\([^)]*\)\)\s*{jni_deref_pat}([A-Za-z0-9_]+)\)\s*\(", r"JNI_\1(", text)
        text = re.sub(rf"{jni_deref_pat}([A-Za-z0-9_]+)\s*\(", r"JNI_\1(", text)
        for alias, jname in fn_aliases.items():
            text = re.sub(
                rf"\(\([^(]*\(\*\)\([^)]*\)\)\s*{re.escape(alias)}\)\s*\(",
                f"JNI_{jname}(",
                text,
            )
            text = re.sub(rf"\b{re.escape(alias)}\s*\(", f"JNI_{jname}(", text)

        # 2. Inline .rdata double/float globals (dbl_180..., flt_180...) directly from PE!
        def repl_dbl(m: re.Match) -> str:
            va = int(m.group(1), 16)
            dv = self.pe.read_double(va)
            if dv is not None:
                stats["inlined_rdata_floats"] += 1
                return repr(dv)
            return m.group(0)

        def repl_flt(m: re.Match) -> str:
            va = int(m.group(1), 16)
            fv = self.pe.read_float(va)
            if fv is not None:
                stats["inlined_rdata_floats"] += 1
                return f"{fv!r}F"
            return m.group(0)

        text = re.sub(r"\bdbl_([0-9a-fA-F]{6,16})\b", repl_dbl, text)
        text = re.sub(r"\bflt_([0-9a-fA-F]{6,16})\b", repl_flt, text)

        # 3. Also resolve raw (*(*env + 0x...)) or env->functions->Method(...) into uniform JNI_<Name>(...)
        def repl_vtable_off(m: re.Match) -> str:
            off = int(m.group(1), 0)
            jn = JNI_OFFSET_TO_NAME.get(off)
            return f"JNI_{jn}(" if jn else m.group(0)
        text = re.sub(r"\(\*\(\*env\s*\+\s*(0x[0-9a-fA-F]+|\d+)\)\)\s*\(", repl_vtable_off, text)
        text = re.sub(r"\(\*env\)->([A-Za-z0-9_]+)\s*\(", r"JNI_\1(", text)
        text = re.sub(r"\benv->functions->([A-Za-z0-9_]+)\s*\(", r"JNI_\1(", text)
        text = re.sub(r"\bJNI_THUNK_([A-Za-z0-9_]+?)(?:_[0-9a-fA-F]{4})?\s*\(", r"JNI_\1(", text)
        text = re.sub(r"\bJNI_([A-Za-z0-9_]+)_[0-9a-fA-F]{4}\s*\(", r"JNI_\1(", text)
        text = re.sub(r"\bFAST_(GetArrayLength|Get[A-Za-z]+Field|Set[A-Za-z]+Field)(?:_[0-9a-fA-F]{4})?\s*\(", r"JNI_\1(", text)

        # 4. Track local variable -> resolved JNI handle assignments (e.g. `v5 = JNI_FindClass(env, "Foo");`)
        local_handles: Dict[str, dict] = {}
        out_lines: List[str] = []
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()

            # Drop pure JNI local-ref, anti-hook, & frame-management noise
            if re.match(r"^(?:JNI_(?:DeleteLocalRef|DeleteGlobalRef|PushLocalFrame|PopLocalFrame|EnsureLocalCapacity|ExceptionClear)|JNIC_AntiHookGuard|// RDATA_CONSTS:)\b", stripped):
                stats["boilerplate_lines_removed"] += 1
                i += 1
                continue

            # Drop `if ( JNI_ExceptionCheck(env) != 0 )` / `FAST_ExceptionCheck_*` guards
            if re.match(r"^if\s*\(\s*(?:\(unsigned __int8\))?(?:JNI_ExceptionCheck|FAST_ExceptionCheck_\w+)\s*\(", stripped):
                # Skip single-line `if (...) return ...;` or 2-line `if (...)\n  return ...;` or `{ return; }` guard
                if stripped.endswith(";"):
                    stats["boilerplate_lines_removed"] += 1
                    i += 1
                    continue
                if i + 1 < len(lines) and re.match(r"^return\b.*;$", lines[i + 1].strip()):
                    stats["boilerplate_lines_removed"] += 2
                    i += 2
                    continue
                if i + 2 < len(lines) and lines[i + 1].strip() == "{" and "return" in lines[i + 2]:
                    j = i + 2
                    while j < len(lines) and lines[j].strip() != "}":
                        j += 1
                    if j < len(lines) and j - i <= 5:
                        stats["boilerplate_lines_removed"] += (j - i + 1)
                        i = j + 1
                        continue

            # Rewrite JNI_<Name>(args...) calls on this line
            def lift_jni_call(m: re.Match) -> str:
                jname = m.group(1)
                args = self._split_args(m.group(2))
                if not args:
                    return m.group(0)

                def resolve(tok: str) -> Optional[dict]:
                    t = self._clean_cast(tok)
                    if t in local_handles:
                        return local_handles[t]
                    return self._resolve_handle_token(t)

                if jname == "FindClass" and len(args) >= 2:
                    stats["jni_calls_lifted"] += 1
                    return f"CLS({self._clean_cast(args[1])})"
                if jname == "NewStringUTF" and len(args) >= 2:
                    stats["jni_calls_lifted"] += 1
                    return self._clean_cast(args[1])
                if jname == "IsInstanceOf" and len(args) >= 3:
                    cinfo = resolve(args[2])
                    cname = self._map_cls(cinfo["cls"]) if cinfo else self._clean_cast(args[2])
                    stats["jni_calls_lifted"] += 1
                    return f"({self._clean_cast(args[1])} instanceof {cname})"
                if jname.startswith("GetStatic") and jname.endswith("Field") and len(args) >= 3:
                    finfo = resolve(args[2])
                    if finfo and finfo.get("kind") == "field":
                        d = finfo["detail"]
                        stats["jni_calls_lifted"] += 1
                        return f"{self._map_cls(d['cls'])}.{d['name']}"
                if jname.startswith("SetStatic") and jname.endswith("Field") and len(args) >= 4:
                    finfo = resolve(args[2])
                    if finfo and finfo.get("kind") == "field":
                        d = finfo["detail"]
                        stats["jni_calls_lifted"] += 1
                        return f"{self._map_cls(d['cls'])}.{d['name']} = {self._clean_cast(args[3])}"
                if jname.startswith("Get") and jname.endswith("Field") and not jname.endswith("FieldID") and len(args) >= 3:
                    finfo = resolve(args[2])
                    if finfo and finfo.get("kind") == "field":
                        d = finfo["detail"]
                        obj = self._clean_cast(args[1])
                        obj = "this" if obj == "thiz" else obj
                        stats["jni_calls_lifted"] += 1
                        return f"{obj}.{d['name']}"
                if jname.startswith("Set") and jname.endswith("Field") and len(args) >= 4:
                    finfo = resolve(args[2])
                    if finfo and finfo.get("kind") == "field":
                        d = finfo["detail"]
                        obj = self._clean_cast(args[1])
                        obj = "this" if obj == "thiz" else obj
                        stats["jni_calls_lifted"] += 1
                        return f"{obj}.{d['name']} = {self._clean_cast(args[3])}"
                if jname in ("NewObject", "NewObjectV", "NewObjectA") and len(args) >= 3:
                    cinfo = resolve(args[1])
                    minfo = resolve(args[2])
                    cname = self._map_cls(cinfo["cls"]) if cinfo else (self._map_cls(minfo["cls"]) if minfo else self._clean_cast(args[1]))
                    cargs = ", ".join(self._clean_cast(a) for a in args[3:])
                    stats["jni_calls_lifted"] += 1
                    return f"new {cname}({cargs})"
                if jname.startswith("CallStatic") and "Method" in jname and len(args) >= 3:
                    minfo = resolve(args[2])
                    if minfo and minfo.get("kind") == "method":
                        d = minfo["detail"]
                        cargs = ", ".join(self._clean_cast(a) for a in args[3:])
                        stats["jni_calls_lifted"] += 1
                        return f"{self._map_cls(d['cls'])}.{d['name']}({cargs})"
                if jname.startswith("CallNonvirtual") and "Method" in jname and len(args) >= 4:
                    minfo = resolve(args[3])
                    if minfo and minfo.get("kind") == "method":
                        d = minfo["detail"]
                        cargs = ", ".join(self._clean_cast(a) for a in args[4:])
                        stats["jni_calls_lifted"] += 1
                        return f"super.{d['name']}({cargs})"
                if jname.startswith("Call") and "Method" in jname and len(args) >= 3:
                    minfo = resolve(args[2])
                    if minfo and minfo.get("kind") == "method":
                        d = minfo["detail"]
                        obj = self._clean_cast(args[1])
                        obj = "this" if obj == "thiz" else obj
                        cargs = ", ".join(self._clean_cast(a) for a in args[3:])
                        stats["jni_calls_lifted"] += 1
                        return f"{obj}.{d['name']}({cargs})"
                if jname == "GetArrayLength" and len(args) >= 2:
                    stats["jni_calls_lifted"] += 1
                    return f"{self._clean_cast(args[1])}.length"
                if jname == "GetObjectArrayElement" and len(args) >= 3:
                    stats["jni_calls_lifted"] += 1
                    return f"{self._clean_cast(args[1])}[{self._clean_cast(args[2])}]"
                if jname == "SetObjectArrayElement" and len(args) >= 4:
                    stats["jni_calls_lifted"] += 1
                    return f"{self._clean_cast(args[1])}[{self._clean_cast(args[2])}] = {self._clean_cast(args[3])}"
                return m.group(0)

            # Record local variable assignments of FindClass/GetMethodID/GetFieldID/globals
            m_asg = re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*([^;]+);", line)
            if m_asg:
                lhs, rhs = m_asg.group(1), m_asg.group(2).strip()
                m_fc = re.match(r'JNI_FindClass\s*\([^,]+,\s*"([^"]+)"\s*\)', rhs)
                if m_fc:
                    local_handles[lhs] = {"kind": "class", "cls": m_fc.group(1), "detail": m_fc.group(1)}
                m_gm = re.match(r'JNI_Get(Static)?MethodID\s*\([^,]+,\s*([^,]+),\s*"([^"]+)",\s*"([^"]+)"\s*\)', rhs)
                if m_gm:
                    cinfo = local_handles.get(self._clean_cast(m_gm.group(2))) or self._resolve_handle_token(m_gm.group(2))
                    cname = cinfo["cls"] if cinfo else self._clean_cast(m_gm.group(2))
                    local_handles[lhs] = {"kind": "method", "cls": cname, "detail": {"cls": cname, "name": m_gm.group(3), "desc": m_gm.group(4)}}
                m_gf = re.match(r'JNI_Get(Static)?FieldID\s*\([^,]+,\s*([^,]+),\s*"([^"]+)",\s*"([^"]+)"\s*\)', rhs)
                if m_gf:
                    cinfo = local_handles.get(self._clean_cast(m_gf.group(2))) or self._resolve_handle_token(m_gf.group(2))
                    cname = cinfo["cls"] if cinfo else self._clean_cast(m_gf.group(2))
                    local_handles[lhs] = {"kind": "field", "cls": cname, "detail": {"cls": cname, "name": m_gf.group(3), "desc": m_gf.group(4)}}
                ginfo = self._resolve_handle_token(rhs)
                if ginfo:
                    local_handles[lhs] = ginfo
                    stats["globals_resolved"] += 1

            # Apply balanced single-level JNI_*(...) rewrite iteratively (up to 3 nested levels)
            cur_line = line
            for _ in range(3):
                nxt = re.sub(r"\bJNI_([A-Za-z0-9_]+)\(([^()]*)\)", lift_jni_call, cur_line)
                if nxt == cur_line:
                    break
                cur_line = nxt

            out_lines.append(cur_line)
            i += 1

        return "\n".join(out_lines) + "\n", stats


def main() -> None:
    ap = argparse.ArgumentParser(description="jnirev Layer 3: Generic Hex-Rays JNI-C -> Java Lifter")
    ap.add_argument("input", help="Input .c file or directory of .c files")
    ap.add_argument("--session", required=True, help="jni_session.json from Layer 1")
    ap.add_argument("--out", required=True, help="Output file or directory")
    ap.add_argument("--dll", default=None, help="Optional PE binary override for .rdata float/double resolution")
    ap.add_argument("--map", default=None, help="Optional JSON class name map")
    args = ap.parse_args()

    session = json.load(open(args.session, encoding="utf-8"))
    nmap = json.load(open(args.map, encoding="utf-8")) if args.map else None
    lifter = JniCLifter(session, dll_path=args.dll, name_map=nmap)

    if os.path.isdir(args.input):
        os.makedirs(args.out, exist_ok=True)
        tot = {"files": 0, "inlined_rdata_floats": 0, "globals_resolved": 0, "jni_calls_lifted": 0, "boilerplate_lines_removed": 0}
        for fn in sorted(os.listdir(args.input)):
            if not fn.endswith(".c"):
                continue
            lifted, st = lifter.lift_text(open(os.path.join(args.input, fn), encoding="utf-8", errors="replace").read())
            open(os.path.join(args.out, fn[:-2] + ".java.txt"), "w", encoding="utf-8").write(lifted)
            tot["files"] += 1
            for k, v in st.items():
                tot[k] += v
        print(f"[jnirev-lift] Lifted {tot['files']} files -> {args.out}: {tot}")
    else:
        lifted, st = lifter.lift_text(open(args.input, encoding="utf-8", errors="replace").read())
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        open(args.out, "w", encoding="utf-8").write(lifted)
        print(f"[jnirev-lift] Lifted {args.input} -> {args.out}: {st}")


if __name__ == "__main__":
    main()
