"""
scripts/build_jars.py - Reproducible, PII-free prebuilt JAR builder for deobf-tools.

Builds and audits:
  - bin/zkm-deobf.jar        (ZkmCli + all ZKM static deobfuscators + ASM 9.9)
  - bin/verify-tools.jar     (VerifyCli + all bytecode/source verifiers + ASM 9.9)
  - bin/deobf-vineflower.jar (sanitized reproducible repack of deobf-vineflower/deobf-vineflower.jar)

Guarantees:
  - Fixed ZIP entry timestamps (2025-01-01 00:00:00) and deterministic entry ordering.
  - Clean MANIFEST.MF with zero username, hostname, or local path metadata.
  - Automatic binary PII/path scan across every entry of every built JAR.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = ROOT / "lib"
BIN_DIR = ROOT / "bin"
FIXED_DT = (2025, 1, 1, 0, 0, 0)


def find_jdk21_javac() -> str:
    env_javac = os.environ.get("DEOBF_JAVAC")
    if env_javac and Path(env_javac).is_file():
        return env_javac

    candidates: List[Path] = []
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidates.append(Path(java_home) / "bin" / ("javac.exe" if os.name == "nt" else "javac"))

    which_javac = shutil.which("javac")
    if which_javac:
        candidates.append(Path(which_javac))

    if os.name == "nt":
        for base in [Path(r"C:\Program Files\Java"), Path(r"C:\Program Files\Eclipse Adoptium"), Path(r"C:\Program Files\Microsoft")]:
            if base.is_dir():
                for child in sorted(base.iterdir(), reverse=True):
                    p = child / "bin" / "javac.exe"
                    if p.is_file():
                        candidates.append(p)

    for c in candidates:
        if not c.is_file():
            continue
        try:
            r = subprocess.run([str(c), "-version"], capture_output=True, text=True, timeout=5)
            ver_txt = (r.stdout + r.stderr).strip()
            m = re.search(r"javac\s+(\d+)", ver_txt)
            if m and int(m.group(1)) >= 21:
                return str(c)
        except Exception:
            continue
    raise RuntimeError("JDK 21+ javac not found. Set JAVA_HOME or DEOBF_JAVAC to a JDK 21+ installation.")


def collect_java_sources(src_root: Path) -> List[Path]:
    out = []
    for p in sorted(src_root.rglob("*.java")):
        if "classes" in p.parts or "build" in p.parts:
            continue
        out.append(p)
    return out


def write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_DT)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zf.writestr(zi, data)


def build_fat_jar(
    javac: str,
    src_root: Path,
    main_class: str,
    out_jar: Path,
    asm_jars: List[Path],
) -> None:
    sources = collect_java_sources(src_root)
    if not sources:
        raise RuntimeError(f"No .java sources found under {src_root}")

    with tempfile.TemporaryDirectory(prefix="deobf_build_") as tmp:
        cls_dir = Path(tmp) / "classes"
        cls_dir.mkdir(parents=True, exist_ok=True)
        cp = os.pathsep.join(str(j) for j in asm_jars)
        cmd = [
            javac,
            "--release", "21",
            "-encoding", "UTF-8",
            "-g:lines,source",
            "-cp", cp,
            "-d", str(cls_dir),
            *[str(s) for s in sources],
        ]
        print(f"[build] Compiling {len(sources)} sources from {src_root.name}/ ...", flush=True)
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write(res.stdout + res.stderr)
            raise RuntimeError(f"javac failed for {src_root}")

        entries: dict[str, bytes] = {}

        # Merge ASM classes first (skipping signatures, module-info, and third-party manifests)
        for jpath in sorted(asm_jars, key=lambda p: p.name):
            with zipfile.ZipFile(jpath, "r") as zf:
                for zi in zf.infolist():
                    nm = zi.filename
                    if zi.is_dir():
                        continue
                    if nm.startswith("META-INF/") or nm == "module-info.class":
                        continue
                    entries[nm] = zf.read(nm)

        # Add our compiled classes (overwriting any conflicts)
        for p in sorted(cls_dir.rglob("*.class")):
            arc = p.relative_to(cls_dir).as_posix()
            entries[arc] = p.read_bytes()

        manifest = (
            "Manifest-Version: 1.0\r\n"
            f"Main-Class: {main_class}\r\n"
            "Created-By: deobf-tools\r\n"
            "\r\n"
        ).encode("utf-8")

        out_jar.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_jar, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
            write_zip_entry(zout, "META-INF/MANIFEST.MF", manifest)
            for arc in sorted(entries.keys()):
                write_zip_entry(zout, arc, entries[arc])

    print(f"[build] Wrote {out_jar.relative_to(ROOT)} ({out_jar.stat().st_size:,} bytes, {len(entries)} entries)", flush=True)


def sanitize_vineflower_jar(src_jar: Path, out_jar: Path) -> None:
    if not src_jar.is_file():
        raise RuntimeError(f"Missing built Vineflower JAR: {src_jar}")
    entries: dict[str, bytes] = {}
    with zipfile.ZipFile(src_jar, "r") as zin:
        for zi in zin.infolist():
            if zi.is_dir():
                continue
            nm = zi.filename
            if nm == "META-INF/MANIFEST.MF":
                continue
            entries[nm] = zin.read(nm)

    manifest = (
        "Manifest-Version: 1.0\r\n"
        "Main-Class: org.jetbrains.java.decompiler.main.decompiler.ConsoleDecompiler\r\n"
        "Implementation-Name: Vineflower\r\n"
        "Implementation-Version: 1.12.0+deobf\r\n"
        "Automatic-Module-Name: org.jetbrains.java.decompiler\r\n"
        "Created-By: deobf-tools\r\n"
        "\r\n"
    ).encode("utf-8")

    out_jar.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_jar, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zout:
        write_zip_entry(zout, "META-INF/MANIFEST.MF", manifest)
        for arc in sorted(entries.keys()):
            write_zip_entry(zout, arc, entries[arc])

    print(f"[build] Wrote {out_jar.relative_to(ROOT)} ({out_jar.stat().st_size:,} bytes, {len(entries)} entries)", flush=True)


def audit_jar_for_pii(jar_path: Path) -> None:
    tokens = [
        rb"C:\\Users\\",
        rb"C:/Users/",
        rb"D:\\projects\\",
        rb"D:/projects/",
        rb"/Users/",
        rb"/home/",
        rb"@gmail\.",
        rb"@outlook\.",
        rb"ghp_",
        rb"github_pat_",
        rb"BEGIN .*PRIVATE KEY",
    ]
    user = os.environ.get("USERNAME") or os.environ.get("USER")
    if user and len(user) >= 3:
        tokens.append(re.escape(user.encode("utf-8")))
    host = socket.gethostname()
    if host and len(host) >= 4:
        tokens.append(re.escape(host.encode("utf-8")))

    pat = re.compile(b"(" + b"|".join(tokens) + b")", re.I)
    hits = []
    with zipfile.ZipFile(jar_path, "r") as zf:
        for zi in zf.infolist():
            data = zf.read(zi.filename)
            m = pat.search(data)
            if m:
                s = max(0, m.start() - 15)
                e = min(len(data), m.end() + 35)
                hits.append((zi.filename, m.group(0).decode("latin1"), repr(data[s:e])))
    if hits:
        for fn, tok, ctx in hits[:10]:
            print(f"  [PII FAIL] {jar_path.name}!{fn} matched {tok!r}: {ctx}", file=sys.stderr)
        raise RuntimeError(f"PII/path audit failed for {jar_path} ({len(hits)} hits)")
    print(f"[audit] PASS (0 PII/path leaks): {jar_path.relative_to(ROOT)}", flush=True)


def main() -> int:
    javac = find_jdk21_javac()
    print(f"[build] Using javac: {javac}", flush=True)

    asm_jars = sorted(LIB_DIR.glob("asm*.jar"))
    if len(asm_jars) < 5:
        raise RuntimeError(f"Expected ASM 9.x JARs in {LIB_DIR}, found {[p.name for p in asm_jars]}")

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    zkm_jar = BIN_DIR / "zkm-deobf.jar"
    verify_jar = BIN_DIR / "verify-tools.jar"
    vf_jar = BIN_DIR / "deobf-vineflower.jar"

    build_fat_jar(javac, ROOT / "zkm", "ZkmCli", zkm_jar, asm_jars)
    build_fat_jar(javac, ROOT / "verify", "VerifyCli", verify_jar, asm_jars)
    vf_candidates = sorted((ROOT / "deobf-vineflower" / "build" / "libs").glob("vineflower-*.jar"))
    vf_candidates = [p for p in vf_candidates if not p.name.endswith(("-sources.jar", "-javadoc.jar", "-slim.jar"))]
    vf_src = vf_candidates[-1] if vf_candidates else (ROOT / "deobf-vineflower" / "deobf-vineflower.jar")
    if not vf_src.is_file() and vf_jar.is_file():
        vf_src = vf_jar
    if vf_src.resolve() == vf_jar.resolve():
        print(f"[build] Reusing existing {vf_jar.relative_to(ROOT)}", flush=True)
    else:
        sanitize_vineflower_jar(vf_src, vf_jar)

    for j in (zkm_jar, verify_jar, vf_jar):
        audit_jar_for_pii(j)

    print("[build] All prebuilt JARs built and verified clean.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
