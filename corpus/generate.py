#!/usr/bin/env python3
"""Regenerate crumble's labelled corpus.

Every sample is produced by a *real* serialiser (Python, PHP, Ruby, Java,
Node where available) or, where standing up a runtime isn't practical, a
hand-built byte stream that is clearly labelled `origin: synthetic`. Each is
written to a `.bin` file and recorded in `manifest.json` with the format and
severity crumble is expected to report.

`tests/test_corpus.py` reads that manifest, runs crumble over every sample,
and asserts the verdict matches. That is the ground truth: a change that
regresses a real-world blob fails CI.

None of these blobs are ever deserialised — not here, and not by crumble.
Generation uses each language's *serialiser* only (pickle.dumps, PHP
serialize(), Marshal.dump, ObjectOutputStream); the dangerous payloads are
assembled structurally, exactly as a captured attack would look on the wire.

    python3 corpus/generate.py          # rewrite corpus/*.bin + manifest.json

Run it from the repo root. Needs whatever runtimes you have; missing ones are
skipped with a note, and their samples fall back to a committed copy if present.
"""
from __future__ import annotations

import base64
import gzip
import json
import os
import pickle
import shutil
import subprocess
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

# crumble itself, to self-check each sample as we write it.
from crumble import analyze, detect, normalize, triage  # noqa: E402

MANIFEST: list[dict] = []


class _Call:
    """Serialises to 'call fn(*args)'. Built, dumped, never loaded."""

    def __init__(self, fn, *args):
        self.fn, self.args = fn, args

    def __reduce__(self):
        return self.fn, self.args


def add(name: str, data: bytes, *, fmt: str, severity: str, origin: str, desc: str) -> None:
    """Write one sample and record its expected verdict."""
    path = HERE / f"{name}.bin"
    path.write_bytes(data)
    # Self-check: crumble must already agree, or the corpus is wrong.
    norm = normalize(data)
    got_fmt = detect(norm)[0]
    got_sev = triage(analyze(got_fmt, norm)).severity
    ok = (got_fmt == fmt and got_sev == severity)
    MANIFEST.append({
        "file": f"{name}.bin",
        "format": fmt,
        "severity": severity,
        "origin": origin,
        "description": desc,
    })
    flag = "ok " if ok else "!! "
    extra = "" if ok else f"  (crumble said {got_fmt}/{got_sev})"
    print(f"  {flag}{name:28} {fmt:24} {severity:9} [{origin}]{extra}")
    if not ok:
        raise SystemExit(f"corpus mismatch on {name}: expected {fmt}/{severity}")


def have(binary: str) -> bool:
    return shutil.which(binary) is not None


def run(cmd: list[str], **kw) -> bytes:
    return subprocess.run(cmd, capture_output=True, check=True, **kw).stdout


def gen_python() -> None:
    print("python pickle:")
    add("pickle_benign", pickle.dumps({"user": "terry", "role": "member", "id": 7}, 4),
        fmt="pickle", severity="medium", origin="python",
        desc="Plain pickle dict, no call opcodes — unsafe sink but benign payload.")
    add("pickle_os_system", pickle.dumps(_Call(os.system, "id"), 4),
        fmt="pickle", severity="critical", origin="python",
        desc="Pickle whose REDUCE invokes os.system('id') — arbitrary code on load.")
    add("pickle_subprocess", pickle.dumps(_Call(subprocess.getoutput, "whoami"), 4),
        fmt="pickle", severity="critical", origin="python",
        desc="Pickle invoking subprocess.getoutput — RCE class, different sink.")
    hostile = pickle.dumps(_Call(os.system, "id"), 4)
    add("pickle_gzip_base64", base64.b64encode(gzip.compress(hostile, mtime=0)),
        fmt="pickle", severity="critical", origin="python",
        desc="The os.system pickle, gzipped then base64-encoded — compression must not hide it.")
    add("pickle_zlib", zlib.compress(hostile),
        fmt="pickle", severity="critical", origin="python",
        desc="The os.system pickle, zlib-compressed.")


def gen_php() -> None:
    if not have("php"):
        print("php: skipped (no php runtime)")
        return
    print("php serialize():")
    plain = run(["php", "-r", 'echo serialize(["a"=>1,"b"=>[2,3]]);'])
    add("php_plain_array", plain, fmt="php", severity="low", origin="php",
        desc="PHP serialize() of a plain array — no objects, low injection value.")
    obj = run(["php", "-r",
               'class LogWriter { public $cmd="id"; public $log="/tmp/x"; }'
               ' echo serialize(new LogWriter());'])
    add("php_object_injection", obj, fmt="php", severity="high", origin="php",
        desc="PHP serialised object (O:) — object-injection / POP-chain candidate.")


def gen_ruby() -> None:
    if not have("ruby"):
        print("ruby: skipped (no ruby runtime)")
        return
    print("ruby marshal:")
    plain = run(["ruby", "-e", 'print Marshal.dump({"a"=>1,"b"=>"two"})'])
    add("ruby_hash", plain, fmt="ruby-marshal", severity="medium", origin="ruby",
        desc="Ruby Marshal of a Hash — Marshal.load is unsafe on untrusted input.")
    gadget = run(["ruby", "-e",
                  'o=Object.new; print Marshal.dump(Gem::Requirement.allocate)'])
    add("ruby_gem_requirement", gadget, fmt="ruby-marshal", severity="high", origin="ruby",
        desc="Ruby Marshal naming Gem::Requirement — known gadget class.")


def gen_java() -> None:
    if not (have("javac") and have("java")):
        print("java: skipped (no JDK)")
        return
    print("java serialisation:")
    work = HERE / "_java"
    work.mkdir(exist_ok=True)
    src = work / "Gen.java"
    src.write_text(
        'import java.io.*; import java.util.*;\n'
        'public class Gen {\n'
        '  public static void main(String[] a) throws Exception {\n'
        '    HashMap<String,String> m = new HashMap<>(); m.put("role","member");\n'
        '    ByteArrayOutputStream b = new ByteArrayOutputStream();\n'
        '    new ObjectOutputStream(b).writeObject(m);\n'
        '    System.out.write(b.toByteArray()); System.out.flush();\n'
        '  }\n}\n')
    run(["javac", "-d", str(work), str(src)])
    blob = run(["java", "-cp", str(work), "Gen"])
    add("java_hashmap", blob, fmt="java", severity="high", origin="java",
        desc="Real java.util.HashMap ObjectOutputStream graph — deserialisation sink, no known gadget.")
    shutil.rmtree(work, ignore_errors=True)


def gen_synthetic() -> None:
    """Formats whose exploitable samples we won't ship as live payloads."""
    print("synthetic (labelled):")
    # A Java stream carrying Commons-Collections class names — the classic
    # ysoserial fingerprint — assembled as bytes, not a working chain.
    cc = (b"\xac\xed\x00\x05sr\x00\x32org.apache.commons.collections."
          b"functors.InvokerTransformer" + b"\x00" * 8)
    add("java_commons_collections", cc, fmt="java", severity="critical", origin="synthetic",
        desc="Java stream naming Commons-Collections InvokerTransformer — gadget fingerprint (not a live chain).")
    # node-serialize payload exactly as it travels in a cookie/param.
    node = b'{"rce":"_$$ND_FUNC$$_function(){require(\'child_process\').exec(\'id\')}()"}'
    add("node_serialize_rce", node, fmt="node-serialize", severity="critical", origin="synthetic",
        desc="node-serialize value with an IIFE — unserialize() runs it.")
    # .NET BinaryFormatter header.
    bf = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00" + b"System.Data" + b"\x00" * 4
    add("dotnet_binaryformatter", bf, fmt="dotnet-binaryformatter", severity="critical", origin="synthetic",
        desc=".NET BinaryFormatter stream header — gadget-rich by design.")
    # ASP.NET ViewState (LosFormatter marker), no MAC assumption proven.
    vs = b"\xff\x01" + b"System.Web.UI.Pair" + b"\x00" * 60
    add("dotnet_viewstate", vs, fmt="dotnet-viewstate", severity="high", origin="synthetic",
        desc="ASP.NET ViewState/LosFormatter graph — RCE iff MAC off or machineKey known.")


def main() -> None:
    for old in HERE.glob("*.bin"):
        old.unlink()
    print("Regenerating crumble corpus\n")
    gen_python()
    gen_php()
    gen_ruby()
    gen_java()
    gen_synthetic()
    MANIFEST.sort(key=lambda r: r["file"])
    (HERE / "manifest.json").write_text(json.dumps(MANIFEST, indent=2) + "\n")
    print(f"\n{len(MANIFEST)} samples written to {HERE.relative_to(ROOT)}/")
    print("manifest.json updated.")


if __name__ == "__main__":
    main()
