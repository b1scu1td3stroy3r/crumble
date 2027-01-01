"""Per-format analyzers. Every one is READ-ONLY: it parses bytes structurally
and never calls a deserialiser, so analysing a hostile blob is safe.

Each returns an Analysis with: format, a human structure summary, the class /
callable names referenced, and `danger` flags (the things that make the blob
actually exploitable, not just present).
"""

from __future__ import annotations

import io
import pickletools
import re
from dataclasses import dataclass, field

from .detect import Normalized


@dataclass
class Analysis:
    format: str
    summary: str = ""
    classes: list[str] = field(default_factory=list)      # class / callable names seen
    danger: list[str] = field(default_factory=list)       # exploitability signals
    notes: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)           # structured extras (e.g. ViewState MAC)
    code_exec_capable: bool = False
    truncated: bool = False


# ---------------------------------------------------------------------------
# Python pickle — pickletools.genops disassembles WITHOUT executing.
# ---------------------------------------------------------------------------
_PICKLE_STRING_OPS = {
    "SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
    "SHORT_BINSTRING", "BINSTRING", "STRING", "BINBYTES", "SHORT_BINBYTES",
}
_PICKLE_CALL_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}
# Matched on the top-level package, so importlib.util counts as importlib.
_DANGER_MODULES = {
    "os", "posix", "nt", "subprocess", "_posixsubprocess", "socket", "shutil", "pty",
    "commands", "platform", "ctypes", "sys", "builtins", "__builtin__", "importlib",
    "pickle", "_pickle", "cPickle", "marshal", "runpy", "code", "codeop", "webbrowser",
    "pip", "pdb", "bdb", "timeit", "profile", "cProfile", "trace", "pydoc", "doctest",
}
_DANGER_NAMES = {
    "system", "popen", "exec", "eval", "call", "check_output", "check_call",
    "Popen", "spawn", "spawnl", "spawnv", "run", "getattr", "__import__",
    "compile", "open", "load", "loads", "fromstring", "connect",
    "run_path", "run_module", "runstring", "methodcaller", "urlopen", "urlretrieve",
}
# Plain types from builtins. Ordinary pickles use these all the time, and making
# one doesn't run anything.
_SAFE_BUILTINS = {
    "object", "list", "dict", "set", "frozenset", "tuple", "int", "long", "float",
    "complex", "bool", "str", "unicode", "bytes", "bytearray", "range", "xrange", "slice",
}
_MAX_PICKLES = 100_000


def _dangerous(mod: str, name: str) -> bool:
    if mod in ("builtins", "__builtin__") and name in _SAFE_BUILTINS:
        return False
    return mod.split(".")[0] in _DANGER_MODULES or name in _DANGER_NAMES


def _read_pickle(stream: io.BytesIO) -> tuple[list[str], list[tuple[str, str]], bool]:
    """List one pickle's opcodes and callables, leaving `stream` just after it.

    The last value is False if it broke off before the end.
    """
    opcodes: list[str] = []
    callables: list[tuple[str, str]] = []
    pushes: list[str] = []  # recent string pushes, for STACK_GLOBAL pairing
    memo: dict[int, str | None] = {}  # pickle reuses repeated strings via its memo
    last: str | None = None  # value just pushed, if it was a string
    try:
        for op, arg, _pos in pickletools.genops(stream):
            name = op.name
            opcodes.append(name)
            if name in _PICKLE_STRING_OPS and isinstance(arg, (str, bytes)):
                s = arg if isinstance(arg, str) else arg.decode("latin-1", "replace")
                pushes.append(s)
                last = s
                continue
            if name == "MEMOIZE":
                memo[len(memo)] = last
                continue
            if name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[int(arg)] = last
                continue
            if name in ("GET", "BINGET", "LONG_BINGET"):
                last = memo.get(int(arg))
                if last is not None:
                    pushes.append(last)
                continue
            last = None
            if name in ("GLOBAL", "INST"):
                a2 = (arg.replace("\n", " ") if isinstance(arg, str) else str(arg)).split()
                callables.append((a2[0], a2[1]) if len(a2) >= 2 else (a2[0] if a2 else "?", ""))
                pushes.clear()
            elif name == "STACK_GLOBAL":
                nm = pushes.pop() if pushes else "?"
                mod = pushes.pop() if pushes else "?"
                callables.append((mod, nm))
    except Exception:
        return opcodes, callables, False
    return opcodes, callables, True


def analyze_pickle(data: bytes) -> Analysis:
    a = Analysis(format="pickle")
    stream = io.BytesIO(data)
    opcodes, callables, complete = _read_pickle(stream)
    a.truncated = not complete

    # One file can hold several pickles, one after another, and a program can load
    # them all. Older PyTorch files work this way, with raw numbers after the last.
    count = seen = 1
    while complete and stream.tell() < len(data):
        if seen >= _MAX_PICKLES:
            a.notes.append(f"only the first {_MAX_PICKLES:,} pickles were read")
            break
        start = stream.tell()
        marked = data[start:start + 1] == b"\x80" and data[start + 1:start + 2] in (b"\x02", b"\x03", b"\x04", b"\x05")
        ops, found, complete = _read_pickle(stream)
        seen += 1
        # Leftover bytes can look a bit like a pickle, so only count what's clearly one.
        # Keep going past anything else that's complete, as the next could be the bad one.
        if any(_dangerous(m, n) for m, n in found) or (complete and (marked or found)):
            count += 1
            opcodes += ops
            callables += found

    a.classes = [f"{m}.{n}" if n else m for m, n in callables]
    a.code_exec_capable = any(o in _PICKLE_CALL_OPS for o in opcodes)
    a.danger = [f"references {m}.{n}" for m, n in callables if _dangerous(m, n)]
    invoke = sorted({o for o in opcodes if o in _PICKLE_CALL_OPS})
    a.summary = (f"{len(opcodes)} opcodes; "
                 f"{'invokes ' + ', '.join(invoke) if invoke else 'no call opcodes'}; "
                 f"{len(a.classes)} global(s) referenced")
    if count > 1:
        a.summary = f"{count} pickles in a row; {a.summary}"
    if a.code_exec_capable and a.danger:
        a.danger.insert(0, "call opcode + dangerous global = arbitrary code on load")
    if a.truncated:
        a.notes.append("opcode stream ended early (blob may be partial)")
    return a


# ---------------------------------------------------------------------------
# PHP serialize() — recursive-descent over the well-defined text grammar.
# ---------------------------------------------------------------------------
_PHP_MAX_DEPTH = 100
_PHP_CLASS = re.compile(r'[OC]:\d+:"([\w\\]+)"')


def analyze_php(data: bytes) -> Analysis:
    a = Analysis(format="php")
    s = data.decode("latin-1", "replace")
    classes: list[str] = []
    pos = 0

    def parse(i: int, depth: int = 0) -> tuple[object, int]:
        nonlocal classes
        if depth > _PHP_MAX_DEPTH:
            raise ValueError("nested too deeply")
        t = s[i]
        if t == "N":  # N;
            return None, i + 2
        if t == "b":  # b:0;
            return s[i + 2] == "1", s.index(";", i) + 1
        if t in "id":  # i:123;  d:1.5;
            end = s.index(";", i)
            return s[i + 2:end], end + 1
        if t == "s":  # s:len:"....";
            colon2 = s.index(":", i + 2)
            ln = int(s[i + 2:colon2])
            start = colon2 + 2  # skip :"
            return s[start:start + ln], start + ln + 2  # skip ";
        if t in "rR":  # r:1;  R:1;  back-references
            end = s.index(";", i)
            return s[i:end], end + 1
        if t == "E":  # E:len:"Enum:Case";
            colon2 = s.index(":", i + 2)
            start = colon2 + 2
            ln = int(s[i + 2:colon2])
            return s[start:start + ln], start + ln + 2
        if t == "C":  # C:len:"Class":len:{custom data}
            colon2 = s.index(":", i + 2)
            ln = int(s[i + 2:colon2])
            start = colon2 + 2
            cls = s[start:start + ln]
            classes.append(cls)
            j = start + ln + 2
            colon3 = s.index(":", j)
            body = colon3 + 2
            size = int(s[j:colon3])
            return {"object": cls, "custom": s[body:body + size]}, body + size + 1
        if t == "a":  # a:count:{ k;v; ... }
            colon2 = s.index(":", i + 2)
            n = int(s[i + 2:colon2])
            j = colon2 + 2  # skip :{
            items = []
            for _ in range(n):
                k, j = parse(j, depth + 1)
                v, j = parse(j, depth + 1)
                items.append((k, v))
            return {"array": items}, j + 1  # skip }
        if t == "O":  # O:len:"Class":count:{ prop;v; ... }
            colon2 = s.index(":", i + 2)
            ln = int(s[i + 2:colon2])
            start = colon2 + 2
            cls = s[start:start + ln]
            classes.append(cls)
            j = start + ln + 2  # skip ":
            colon3 = s.index(":", j)
            n = int(s[j:colon3])
            j = colon3 + 2  # skip :{
            props = []
            for _ in range(n):
                k, j = parse(j, depth + 1)
                v, j = parse(j, depth + 1)
                props.append((k, v))
            return {"object": cls, "props": props}, j + 1
        raise ValueError(f"unknown token {t!r} at {i}")

    try:
        _tree, pos = parse(0)
    except (ValueError, IndexError, RecursionError):
        a.truncated = True
        # The tree is incomplete, so sweep the rest for object headers instead of
        # letting a malformed or deeply nested blob hide them.
        classes += [m.group(1) for m in _PHP_CLASS.finditer(s)]

    classes = [c for c in classes if c]
    a.classes = list(dict.fromkeys(classes))
    a.code_exec_capable = bool(classes)  # object injection needs a POP chain on the server
    if classes:
        a.danger.append(f"instantiates object(s): {', '.join(a.classes)} — PHP object injection candidate")
    a.summary = (f"{len(a.classes)} class(es) instantiated" if a.classes
                 else "no objects (plain data — low injection value)")
    if a.truncated:
        a.notes.append("parse ended early (blob may be partial or not PHP serialize)")
    return a


# ---------------------------------------------------------------------------
# Java serialisation — heuristic class/field name extraction + gadget match.
# ---------------------------------------------------------------------------
_JAVA_TOKEN = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$./;\[]{2,160}")
_GADGET_KEYWORDS = {
    "commons.collections": "Commons-Collections (classic ysoserial chain)",
    "InvokerTransformer": "Commons-Collections InvokerTransformer gadget",
    "InstantiateTransformer": "Commons-Collections transformer gadget",
    "TemplatesImpl": "TemplatesImpl bytecode-loading gadget",
    "commons.beanutils": "Commons-BeanUtils gadget",
    "groovy": "Groovy gadget (MethodClosure / ConvertedClosure)",
    "springframework": "Spring gadget chain",
    "com.sun.syndication": "ROME (ToStringBean) gadget",
    "com.rometools": "ROME (ToStringBean) gadget",
    "hibernate": "Hibernate gadget",
    "AnnotationInvocationHandler": "JDK AnnotationInvocationHandler (CC/JDK7u21)",
    "JdbcRowSetImpl": "JdbcRowSetImpl JNDI gadget",
    "javassist": "Javassist bytecode gadget",
    "clojure": "Clojure gadget",
    "C3P0": "C3P0 JNDI/hex gadget",
    "bsh.": "BeanShell gadget",
}


def analyze_java(data: bytes) -> Analysis:
    a = Analysis(format="java")
    if data[:2] != b"\xac\xed":
        a.notes.append("no 0xACED magic — may be JSF/base64-wrapped; analysing visible tokens anyway")
    tokens: list[str] = []
    for m in _JAVA_TOKEN.finditer(data):
        tok = m.group().decode("latin-1")
        # class/field-ish: has a dot or looks like a Java identifier of real length
        if ("." in tok or tok[0].isalpha()) and len(tok) >= 3:
            tokens.append(tok)
    seen = list(dict.fromkeys(tokens))
    # Keep the class-looking ones (dotted or CamelCase) for display
    classes = [t for t in seen if ("." in t or (t[:1].isupper() and any(c.islower() for c in t)))]
    a.classes = classes[:60]

    low = data.decode("latin-1", "replace").lower()
    disp = data.decode("latin-1", "replace")
    for kw, label in _GADGET_KEYWORDS.items():
        if kw.lower() in low or kw in disp:
            a.danger.append(f"gadget signature: {label}")
    a.code_exec_capable = bool(a.danger)
    a.summary = (f"{len(seen)} tokens, {len(classes)} class-like; "
                 f"{'KNOWN GADGET present' if a.danger else 'no known gadget library matched'}")
    if not a.danger:
        a.notes.append("no known gadget matched — may still be exploitable with a custom/unknown chain")
    return a


# ---------------------------------------------------------------------------
# .NET — ViewState (LosFormatter) and BinaryFormatter.
# ---------------------------------------------------------------------------
_NET_TYPE = re.compile(rb"[A-Za-z0-9_.+`]{3,}(?:, [A-Za-z0-9_.]+(?:, Version=[\d.]+)?)?")
_BF_HEADER = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff"
# HMAC output sizes → the algorithm EnableViewStateMac would be using.
_MAC_SIZES = {16: "HMAC-MD5", 20: "HMAC-SHA1", 32: "HMAC-SHA256", 48: "HMAC-SHA384", 64: "HMAC-SHA512"}


def analyze_dotnet(data: bytes, fmt: str, generator: str | None = None, encrypted: bool = False) -> Analysis:
    a = Analysis(format=fmt)
    text = data.decode("latin-1", "replace")
    types = []
    for m in _NET_TYPE.finditer(data):
        t = m.group().decode("latin-1")
        if ("System." in t or ".dll" in t or "Version=" in t or t.count(".") >= 2):
            types.append(t)
    a.classes = list(dict.fromkeys(types))[:40]

    embedded_bf = _BF_HEADER in data or data[:5] == b"\x00\x01\x00\x00\x00"

    if fmt == "dotnet-binaryformatter":
        a.danger.append("BinaryFormatter stream — gadget-rich (TypeConfuseDelegate etc.) if fed untrusted input")
        a.code_exec_capable = True
        a.summary = f"BinaryFormatter; {len(a.classes)} type reference(s)"
        return a

    # --- ViewState (LosFormatter / ObjectStateFormatter) ---
    a.summary = f"ViewState/LosFormatter; {len(a.classes)} type reference(s)"

    if encrypted:
        a.details["encrypted"] = True
        a.notes.append("ViewState is encrypted (__VIEWSTATEENCRYPTED / --encrypted): the payload is AES-protected, "
                       "so you need the machineKey decryption key before MAC or gadgets are even reachable.")

    if embedded_bf:
        a.details["embedded_binaryformatter"] = True
        a.danger.append("embedded BinaryFormatter graph inside ViewState — direct gadget surface if MAC/encryption are weak")
        a.code_exec_capable = True

    if "LosFormatter" in text or any("System.Web" in t for t in a.classes):
        a.danger.append("LosFormatter type graph present — ViewState deserialisation surface")

    # MAC assessment: present the candidate trailing HMAC bytes per algorithm, since
    # which (if any) is real can't be proven from the blob alone.
    cands = {algo: data[-n:].hex() for n, algo in _MAC_SIZES.items() if len(data) > n + 4}
    a.details["mac_candidates"] = cands
    if generator:
        a.details["generator"] = generator

    a.notes.append(
        "MAC presence can't be proven from the blob alone. If EnableViewStateMac is ON, the final "
        "20 / 32 / 48 / 64 bytes are the HMAC (SHA1 / SHA256 / SHA384 / SHA512) over the payload. "
        "Confirm with a differential test: flip the LAST byte and resend — MAC on => "
        "'Validation of viewstate MAC failed' (HTTP 500); MAC off => the page still renders. "
        "MAC off (or a known/leaked machineKey) is the RCE precondition here."
    )
    if generator:
        a.notes.append(
            f"__VIEWSTATEGENERATOR={generator}: combined with a recovered machineKey this lets you forge a "
            "validly-signed ViewState — that forging/exploitation step is outside crumble (viewgen / ysoserial.net)."
        )
    else:
        a.notes.append("Tip: capture __VIEWSTATEGENERATOR too and pass --generator; it's needed to forge once you have a key.")
    return a


# ---------------------------------------------------------------------------
# Ruby Marshal — light: confirm magic, surface symbol/class names.
# ---------------------------------------------------------------------------
_RUBY_TOKEN = re.compile(rb"[A-Z][A-Za-z0-9_:]{2,80}")


def analyze_ruby(data: bytes) -> Analysis:
    a = Analysis(format="ruby-marshal")
    if data[:2] != b"\x04\x08":
        a.notes.append("no 0x0408 Marshal magic")
    names = list(dict.fromkeys(m.group().decode("latin-1") for m in _RUBY_TOKEN.finditer(data)))
    a.classes = names[:40]
    for n in names:
        if n in ("Gem::Requirement", "Gem::Installer", "Gem::SpecFetcher") or "ActiveSupport" in n or "ERB" in n:
            a.danger.append(f"known Ruby gadget class: {n}")
    a.code_exec_capable = bool(a.danger)
    a.summary = f"{len(names)} symbol/class name(s); {'gadget class present' if a.danger else 'no known gadget matched'}"
    a.notes.append("Ruby Marshal parsing is heuristic here — treat class list as indicative")
    return a


# ---------------------------------------------------------------------------
# node-serialize — the function marker is the bug.
# ---------------------------------------------------------------------------
def analyze_node(data: bytes) -> Analysis:
    a = Analysis(format="node-serialize")
    text = data.decode("latin-1", "replace")
    a.code_exec_capable = True
    a.danger.append("_$$ND_FUNC$$_ marker — node-serialize unserialize() with IIFE runs on load (RCE)")
    funcs = re.findall(r"_\$\$ND_FUNC\$\$_(function[^\"]{0,80})", text)
    if funcs:
        a.classes = [f.strip()[:80] for f in funcs[:10]]
    a.summary = "node-serialize payload with embedded function(s)"
    return a


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------
def analyze(fmt: str, norm: Normalized, *, generator: str | None = None, encrypted: bool = False) -> Analysis:
    data = norm.data
    if fmt == "pickle":
        return analyze_pickle(data)
    if fmt == "php":
        return analyze_php(data)
    if fmt == "java":
        return analyze_java(data)
    if fmt in ("dotnet-viewstate", "dotnet-binaryformatter"):
        return analyze_dotnet(data, fmt, generator=generator, encrypted=encrypted)
    if fmt == "ruby-marshal":
        return analyze_ruby(data)
    if fmt == "node-serialize":
        return analyze_node(data)
    return Analysis(format="unknown", summary="unrecognised format — nothing to decode")
