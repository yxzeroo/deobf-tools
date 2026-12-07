"""
Layer 2: jnirev_ida.py — Universal IDAPython / idalib Auto-Annotator & Hex-Rays Batch Exporter.

Consumes `jni_session.json` produced by Layer 1 (`jnirev_emu.py`) and:
  1. Parses standard `jni_ida.h` into IDA's local type library.
  2. Auto-renames and applies exact `JNIEnv*` typed prototypes to every registered native method.
  3. Auto-renames every discovered global `jclass` / `jmethodID` / `jfieldID` in `.data`/`.bss`.
  4. Auto-renames every statically detected JNI wrapper thunk (`JNI_THUNK_<Slot>_<rva>`).
  5. Batch-decompiles selected (or all) registered native methods via Hex-Rays and extracts
     exact `.rdata` IEEE-754 `double`/`float` & UTF-8 constants referenced by each function!

Can be imported and called directly inside IDA MCP (`execute_python`) OR run headless via IDAPython.
"""

from __future__ import annotations

import json
import os
import re
import struct
from typing import Dict, List, Optional

from jni_abi import make_ida_prototype


def _safe_ident(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9_]", "_", s)
    if not s or s[0].isdigit():
        s = "_" + s
    return s[:96]


def apply_session_in_ida(
    session_json_path: str,
    jni_header_path: Optional[str] = None,
    export_c_dir: Optional[str] = None,
    max_decompile: int = 50,
    filter_class: Optional[str] = None,
) -> dict:
    """Run inside IDA / idalib Python environment."""
    import ida_bytes
    import ida_funcs
    import ida_hexrays
    import ida_name
    import ida_typeinf
    import idautils
    import idc

    session = json.load(open(session_json_path, encoding="utf-8"))
    if jni_header_path is None:
        jni_header_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "jni_ida.h")

    # 1. Load jni_ida.h types
    types_loaded = False
    if os.path.exists(jni_header_path):
        hdr = open(jni_header_path, encoding="utf-8").read()
        errs = ida_typeinf.parse_decls(None, hdr, None, ida_typeinf.PT_SIL)
        types_loaded = (errs == 0)

    # 2. Rename JNI wrapper thunks & resolved lazy-cached JNI getters!
    thunks_renamed = 0
    resolved_getters = session.get("resolved_getters", {})
    for va_s, info in session.get("thunks", {}).items():
        va = int(va_s, 0)
        rg = resolved_getters.get(va_s)
        if rg is not None:
            rkind = rg["kind"]
            if rkind == "class":
                tname = f"GET_CLS_{_safe_ident(rg['cls'].split('/')[-1])}_{va & 0xFFFF:04x}"
            elif rkind == "method":
                d = rg["detail"]
                tname = f"GET_MID_{_safe_ident(d['cls'].split('/')[-1])}_{_safe_ident(d['name'])}_{va & 0xFFFF:04x}"
            elif rkind == "field":
                d = rg["detail"]
                tname = f"GET_FID_{_safe_ident(d['cls'].split('/')[-1])}_{_safe_ident(d['name'])}_{va & 0xFFFF:04x}"
            else:
                tname = f"JNI_THUNK_{info['jni_name']}_{va & 0xFFFF:04x}"
        else:
            tname = f"JNI_THUNK_{info['jni_name']}_{va & 0xFFFF:04x}"
        if ida_name.set_name(va, tname, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
            thunks_renamed += 1

    # 3. Rename global JNI handles discovered by Layer 1's memory-write watchpoint
    globals_renamed = 0
    for va_s, info in session.get("global_handles", {}).items():
        va = int(va_s, 0)
        kind = info["kind"]
        if kind == "class":
            gname = "g_CLS_" + _safe_ident(info["cls"].split("/")[-1])
        elif kind == "method":
            d = info["detail"]
            gname = f"g_MID_{_safe_ident(d['cls'].split('/')[-1])}_{_safe_ident(d['name'])}"
        elif kind == "field":
            d = info["detail"]
            gname = f"g_FID_{_safe_ident(d['cls'].split('/')[-1])}_{_safe_ident(d['name'])}"
        else:
            continue
        if ida_name.set_name(va, f"{gname}_{va & 0xFFFF:04x}", ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
            globals_renamed += 1

    # 4. Rename & apply exact JNI prototypes on every registered native method
    funcs_named = 0
    funcs_typed = 0
    to_decompile: List[dict] = []
    for reg in session.get("registered_natives", []):
        va = int(reg["va"], 0)
        cls_short = reg["class"].split("/")[-1]
        fname = f"NAT_{_safe_ident(cls_short)}__{_safe_ident(reg['name'])}_{va & 0xFFFF:04x}"
        if ida_funcs.get_func(va) is None:
            ida_funcs.add_func(va)
        if ida_name.set_name(va, fname, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
            funcs_named += 1
        proto = make_ida_prototype(fname, reg["desc"], is_static=bool(reg.get("static", False))) + ";"
        if idc.SetType(va, proto):
            funcs_typed += 1
        if filter_class is None or filter_class in reg["class"]:
            to_decompile.append({**reg, "ida_name": fname, "va_int": va})

    # 5. Batch-decompile + annotate .rdata float/double constants
    exported: List[dict] = []
    if export_c_dir and ida_hexrays.init_hexrays_plugin():
        os.makedirs(export_c_dir, exist_ok=True)
        for item in to_decompile[:max_decompile]:
            va = item["va_int"]
            try:
                cfunc = ida_hexrays.decompile(va)
            except Exception as e:
                exported.append({"va": item["va"], "name": item["ida_name"], "err": str(e)})
                continue
            if cfunc is None:
                continue
            c_text = str(cfunc)

            # Extract exact .rdata double/float constants referenced by this function
            consts: Dict[str, dict] = {}
            fn = ida_funcs.get_func(va)
            if fn:
                for head in idautils.Heads(fn.start_ea, fn.end_ea):
                    for xref in idautils.DataRefsFrom(head):
                        b8 = ida_bytes.get_bytes(xref, 8)
                        if not b8 or len(b8) < 8:
                            continue
                        mnem = idc.print_insn_mnem(head)
                        if mnem.endswith("sd") or mnem in ("movq", "movapd", "movupd"):
                            dv = struct.unpack("<d", b8)[0]
                            consts[hex(xref)] = {"type": "double", "val": dv}
                        elif mnem.endswith("ss"):
                            fv = struct.unpack("<f", b8[:4])[0]
                            consts[hex(xref)] = {"type": "float", "val": fv}

            hdr_comment = (
                f"// Class: {item['class']}\n"
                f"// Method: {item['name']}{item['desc']} (static={item.get('static', False)})\n"
                f"// VA: {item['va']} (RVA: {item['rva']})\n"
            )
            if consts:
                hdr_comment += "// RDATA_CONSTS: " + json.dumps(consts) + "\n"
            out_path = os.path.join(export_c_dir, f"{item['ida_name']}.c")
            open(out_path, "w", encoding="utf-8").write(hdr_comment + "\n" + c_text + "\n")
            exported.append({"va": item["va"], "name": item["ida_name"], "file": out_path, "lines": c_text.count("\n"), "consts": len(consts)})

    return {
        "types_loaded": types_loaded,
        "thunks_renamed": thunks_renamed,
        "globals_renamed": globals_renamed,
        "funcs_named": funcs_named,
        "funcs_typed": funcs_typed,
        "decompiled_count": len([x for x in exported if "file" in x]),
        "decompiled": exported,
    }
