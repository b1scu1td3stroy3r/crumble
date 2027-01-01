"""Normalise an input blob and identify its serialisation format.

A captured blob arrives wrapped — base64, hex, URL-encoding, gzip, bz2, xz, zlib, or
several layers. `normalize` peels those back to the underlying bytes (keeping the original text
too), and `detect` identifies the format from both text markers and byte magics.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import lzma
import re
import zlib
from dataclasses import dataclass, field
from urllib.parse import unquote_to_bytes

_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX_RE = re.compile(r"^(0x)?[0-9a-fA-F]+$")
_WS_RE = re.compile(r"\s+")
# A captured form/cookie pair: keep only the value that holds the blob.
_FIELD_RE = re.compile(
    r"(?:^|[?&;\s])(?:__VIEWSTATE|javax\.faces\.ViewState|jakarta\.faces\.ViewState)=([^&;\s]+)")
_MAX_LAYERS = 5
# Ceiling on what one compressed layer may unpack to, so a zip bomb can't eat the
# machine. Far bigger than any real blob.
_MAX_INFLATED = 4 * 1024 * 1024


@dataclass
class Normalized:
    raw_text: str
    data: bytes          # best-effort decoded bytes
    layers: list[str] = field(default_factory=list)  # decodings applied, outer->inner


def _try_b64(s: str) -> bytes | None:
    """Decode standard or URL-safe base64, with or without its '=' padding."""
    s = _WS_RE.sub("", s)
    if len(s) < 8 or not _B64_RE.match(s):
        return None
    s = s.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None


def _try_hex(s: str) -> bytes | None:
    s = _WS_RE.sub("", s)
    if not _HEX_RE.match(s):
        return None
    s = s.lower().removeprefix("0x")
    if len(s) < 8 or len(s) % 2:
        return None
    return bytes.fromhex(s)


def _compression(data: bytes) -> str | None:
    """Name the compression `data` claims to use, going by its header alone."""
    if data[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if data[:3] == b"BZh" and data[4:10] == b"1AY&SY":
        return "bz2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    # zlib: method 8 (deflate), window of 32K or less, header a multiple of 31 (RFC 1950).
    if (len(data) > 2 and data[0] & 0x0F == 8 and data[0] >> 4 <= 7
            and (data[0] << 8 | data[1]) % 31 == 0):
        return "zlib"
    return None


def _unpacker(name: str):
    if name == "bz2":
        return bz2.BZ2Decompressor()
    if name == "xz":
        # The file says how much memory it wants, so don't take its word for it.
        return lzma.LZMADecompressor(memlimit=128 * 1024 * 1024)
    return zlib.decompressobj(wbits=47)  # 32 + 15: accept a gzip or zlib header


def _try_inflate(data: bytes) -> tuple[str, bytes] | None:
    """Unpack gzip, bz2, xz or zlib, never producing more than _MAX_INFLATED bytes."""
    name = _compression(data)
    if not name:
        return None
    out = bytearray()
    finished = False
    pos = 0
    # These formats can be glued end to end, and Python reads straight through the
    # joins. Stopping at the first one would hide whatever comes after it.
    while len(out) < _MAX_INFLATED:
        unpacker, finished, size = _unpacker(name), False, 512
        try:
            # Feed it in growing pieces, so lots of tiny streams don't each copy the rest.
            while not unpacker.eof and pos < len(data) and len(out) < _MAX_INFLATED:
                piece = data[pos:pos + size]
                out += unpacker.decompress(piece, _MAX_INFLATED - len(out))
                pos += len(piece)
                size *= 2
        except (zlib.error, lzma.LZMAError, OSError, EOFError, MemoryError):
            break
        finished = unpacker.eof
        if not finished or name == "zlib":
            break
        pos -= len(unpacker.unused_data)
        while data[pos:pos + 1] == b"\x00":  # padding is allowed between them
            pos += 1
        if _compression(data[pos:pos + 10]) != name:
            break
    if not out:
        return None
    if len(out) >= _MAX_INFLATED:
        return f"{name} (first {_MAX_INFLATED // 1024 // 1024} MB only)", bytes(out)
    if finished:
        return name, bytes(out)
    # Ran out of input. The others start with enough to trust a cut-off capture;
    # zlib's two-byte header turns up by chance, so insist on a complete stream.
    return (f"{name} (cut short)", bytes(out)) if name != "zlib" else None


def _peel(data: bytes) -> list[tuple[str, bytes]]:
    """Every decoding that could plausibly apply to `data`, most likely first."""
    inflated = _try_inflate(data)
    if inflated:
        return [inflated]
    try:
        s = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return []  # binary already, so nothing textual left to peel
    if "%" in s:
        dec = unquote_to_bytes(s)
        if dec != s.encode():
            return [("url", dec)]
    # Hex is also valid base64, so offer both and let detection pick the winner.
    options = [("hex", _try_hex(s)), ("base64", _try_b64(s))]
    return [(name, out) for name, out in options if out]


def normalize(blob: str | bytes) -> Normalized:
    """Peel URL / base64 / hex / compressed layers until a known format appears."""
    if isinstance(blob, bytes):
        data, raw_text = blob, blob.decode("latin-1")
    else:
        # Binary read as latin-1 maps 1:1 back to bytes; real text needs UTF-8.
        raw_text = blob
        try:
            data = blob.encode("latin-1")
        except UnicodeEncodeError:
            data = blob.encode("utf-8")

    if not _detect_bytes(data)[1]:
        m = _FIELD_RE.search(raw_text)
        if m:
            data = m.group(1).encode("utf-8")
        elif not _compression(data):  # a checksum can end in a whitespace byte
            data = data.strip()

    # Breadth-first, so the fewest layers that reveal a format win.
    queue: list[tuple[bytes, list[str]]] = [(data, [])]
    fallback: tuple[bytes, list[str]] | None = None
    while queue:
        cur, layers = queue.pop(0)
        if _detect_bytes(cur)[1]:
            return Normalized(raw_text, cur, layers or ["raw"])
        if len(layers) < _MAX_LAYERS:
            for name, out in _peel(cur):
                queue.append((out, layers + [name]))
                # Unpacking cleanly is proof, where hex and base64 are only guesses.
                if fallback is None or name.startswith(("gzip", "bz2", "xz", "zlib")):
                    fallback = (out, layers + [name])
    cur, layers = fallback or (data, ["raw"])
    return Normalized(raw_text, cur, layers)


# --- format detection --------------------------------------------------------

FORMATS = ("java", "dotnet-viewstate", "dotnet-binaryformatter", "php", "pickle", "ruby-marshal", "node-serialize")


def _detect_bytes(data: bytes) -> tuple[str, float, str]:
    """Identify a format from the bytes alone: (format, confidence 0-1, reason)."""
    if b"_$$ND_FUNC$$_" in data:
        return "node-serialize", 0.97, "contains node-serialize function marker _$$ND_FUNC$$_"
    if data[:2] == b"\xac\xed":  # 0xACED, then 2-byte version (usually 0x0005)
        return "java", 0.98, "Java serialisation stream magic 0xACED"
    if data[:2] == b"\x04\x08":
        return "ruby-marshal", 0.9, "Ruby Marshal magic 0x0408"
    if data[:1] == b"\xff" and data[1:2] in (b"\x01", b"\x0f"):
        return "dotnet-viewstate", 0.85, "LosFormatter/ObjectStateFormatter marker 0xFF01"
    if data[:5] == b"\x00\x01\x00\x00\x00":
        return "dotnet-binaryformatter", 0.9, "BinaryFormatter header 00 01 00 00 00"

    # --- PHP serialized (text grammar) ---
    if re.match(rb"[aOCEsibd]:[-\d]", data):
        return "php", 0.85, "PHP serialize() grammar (O:/a:/s:/…)"

    # --- Python pickle (opcode heuristics) ---
    if data[:1] == b"\x80" and len(data) > 1 and data[1] in range(2, 6):
        return "pickle", 0.9, f"pickle protocol {data[1]} opcode (0x80)"
    if data[:1] in (b"(", b"c", b"]", b"}") and data.rstrip(b"\r\n")[-1:] == b".":
        return "pickle", 0.6, "pickle text-protocol framing (ends with STOP '.')"

    return "unknown", 0.0, "no known serialisation markers"


def detect(norm: Normalized) -> tuple[str, float, str]:
    """Return (format, confidence 0-1, one-line reason)."""
    found = _detect_bytes(norm.data)
    if found[1]:
        return found

    # No byte marker: fall back on the name of the field it was captured from.
    text = norm.raw_text.strip()
    if "javax.faces.ViewState" in text or "jakarta.faces.ViewState" in text:
        return "java", 0.8, "JSF ViewState field — Java serialisation underneath"
    if text.startswith("__VIEWSTATE") or "__VIEWSTATE=" in text:
        return "dotnet-viewstate", 0.75, "ASP.NET __VIEWSTATE field"
    return found
