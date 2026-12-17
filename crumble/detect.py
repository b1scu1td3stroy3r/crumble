"""Normalise an input blob and identify its serialisation format.

A captured blob arrives wrapped — base64, hex, URL-encoding, or several layers.
`normalize` peels those back to the underlying bytes (keeping the original text
too), and `detect` identifies the format from both text markers and byte magics.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

_B64_RE = re.compile(r"^[A-Za-z0-9+/=_\-\r\n]+$")
_HEX_RE = re.compile(r"^(0x)?[0-9a-fA-F\r\n ]+$")


@dataclass
class Normalized:
    raw_text: str
    data: bytes          # best-effort decoded bytes
    layers: list[str] = field(default_factory=list)  # decodings applied, outer->inner


def _try_b64(s: str) -> bytes | None:
    s2 = s.strip().replace("\n", "").replace("\r", "")
    if len(s2) < 8 or not _B64_RE.match(s2):
        return None
    for variant in (s2, s2 + "=" * (-len(s2) % 4)):
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                out = fn(variant, validate=False)
                if len(out) >= 3:
                    return out
            except (binascii.Error, ValueError):
                continue
    return None


def _try_hex(s: str) -> bytes | None:
    s2 = s.strip().lower().removeprefix("0x").replace(" ", "").replace("\n", "").replace("\r", "")
    if len(s2) < 8 or len(s2) % 2 or not _HEX_RE.match(s):
        return None
    try:
        return bytes.fromhex(s2)
    except ValueError:
        return None


def normalize(blob: str) -> Normalized:
    """Peel URL / base64 / hex layers to reach the underlying bytes."""
    layers: list[str] = []
    s = blob.strip()

    if "%" in s:
        dec = unquote(s)
        if dec != s:
            layers.append("url")
            s = dec.strip()

    # Prefer the decode that yields a recognisable binary magic; else first that works.
    b = _try_b64(s)
    if b is not None:
        layers.append("base64")
        return Normalized(raw_text=blob, data=b, layers=layers)
    h = _try_hex(s)
    if h is not None:
        layers.append("hex")
        return Normalized(raw_text=blob, data=h, layers=layers)

    return Normalized(raw_text=blob, data=s.encode("latin-1", "replace"), layers=layers or ["raw"])


# --- format detection --------------------------------------------------------

FORMATS = ("java", "dotnet-viewstate", "dotnet-binaryformatter", "php", "pickle", "ruby-marshal", "node-serialize")


def detect(norm: Normalized) -> tuple[str, float, str]:
    """Return (format, confidence 0-1, one-line reason)."""
    text = norm.raw_text.strip()
    data = norm.data

    # --- text-level markers (checked on the original, pre-decode text) ---
    if "_$$ND_FUNC$$_" in text:
        return "node-serialize", 0.97, "contains node-serialize function marker _$$ND_FUNC$$_"
    if "javax.faces.ViewState" in text or "jakarta.faces.ViewState" in text:
        return "java", 0.8, "JSF ViewState field — Java serialisation underneath"
    if text.startswith("__VIEWSTATE") or "__VIEWSTATE=" in text:
        # value after '=' is the real blob; detection still flags ViewState context
        return "dotnet-viewstate", 0.75, "ASP.NET __VIEWSTATE field"

    # --- byte magics ---
    if data[:2] == b"\xac\xed":  # 0xACED, then 2-byte version (usually 0x0005)
        return "java", 0.98, "Java serialisation stream magic 0xACED"
    if data[:2] == b"\x04\x08":
        return "ruby-marshal", 0.9, "Ruby Marshal magic 0x0408"
    if data[:1] == b"\xff" and data[1:2] in (b"\x01", b"\x0f"):
        return "dotnet-viewstate", 0.85, "LosFormatter/ObjectStateFormatter marker 0xFF01"
    if data[:5] == b"\x00\x01\x00\x00\x00":
        return "dotnet-binaryformatter", 0.9, "BinaryFormatter header 00 01 00 00 00"

    # --- PHP serialized (text grammar) ---
    if re.match(r'^[aOsibdN]:\d', text) or re.match(r'^[aOsibdN]:\d', data[:16].decode("latin-1", "replace")):
        return "php", 0.85, "PHP serialize() grammar (O:/a:/s:/…)"

    # --- Python pickle (opcode heuristics) ---
    if data[:1] in (b"\x80",) and len(data) > 1 and data[1] in range(1, 6):
        return "pickle", 0.9, f"pickle protocol {data[1]} opcode (0x80)"
    if data[:1] in (b"(", b"c", b"]", b"}") and data[-1:] == b".":
        return "pickle", 0.6, "pickle text-protocol framing (ends with STOP '.')"

    return "unknown", 0.0, "no known serialisation markers"
