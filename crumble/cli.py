"""crumble CLI.

    crumble '<blob>'                 # positional
    crumble --file capture.bin       # from a file (bytes or text)
    echo '<blob>' | crumble -        # from stdin
    crumble '<viewstate>' --generator CA0B0334 --json

Input may be base64 / hex / URL-encoded, gzip / bz2 / xz / zlib compressed, or raw; crumble
peels it first.
"""

from __future__ import annotations

import argparse
import json
import sys

from .analyzers import analyze
from .detect import detect, normalize
from .triage import triage

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_SEV_COLOUR = {
    "critical": "\033[91m", "high": "\033[93m", "medium": "\033[96m",
    "low": "\033[92m", "none": "\033[2m",
}


def _read_input(args) -> bytes:
    if args.file:
        with open(args.file, "rb") as fh:
            return fh.read()
    if args.blob in (None, "-"):
        return sys.stdin.buffer.read()
    return args.blob.encode("utf-8", "surrogateescape")


def _print_report(norm, fmt, conf, reason, analysis, verdict, no_colour: bool) -> None:
    def c(code: str) -> str:
        return "" if no_colour else code

    print(f"\n{c(_BOLD)}crumble{c(_RESET)} — deserialisation blob triage")
    print(f"{c(_DIM)}{'=' * 60}{c(_RESET)}")
    layers = " -> ".join(norm.layers) if norm.layers else "raw"
    print(f"encoding : {layers}  ({len(norm.data)} bytes)")
    print(f"format   : {c(_BOLD)}{fmt}{c(_RESET)}  {c(_DIM)}({conf:.0%} — {reason}){c(_RESET)}")
    print(f"structure: {analysis.summary}")
    if analysis.classes:
        shown = analysis.classes[:12]
        more = f"  (+{len(analysis.classes) - len(shown)} more)" if len(analysis.classes) > len(shown) else ""
        print(f"classes  : {', '.join(shown)}{more}")
    if analysis.danger:
        print(f"{c(_BOLD)}danger{c(_RESET)}   :")
        for d in analysis.danger:
            print(f"    {c(_SEV_COLOUR['critical'])}![{c(_RESET)} {d}")
    macs = analysis.details.get("mac_candidates")
    if macs:
        print(f"MAC?     : {c(_DIM)}candidate trailing HMAC bytes (only one is real, iff MAC is on):{c(_RESET)}")
        for algo, hexv in macs.items():
            print(f"    {algo:<12} …{hexv[-24:]}")
    for n in analysis.notes:
        print(f"note     : {c(_DIM)}{n}{c(_RESET)}")

    sev = verdict.severity
    print(f"\n{c(_SEV_COLOUR.get(sev, ''))}{c(_BOLD)}VERDICT [{sev.upper()}]{c(_RESET)} {verdict.headline}")
    print(f"next     : {verdict.next_step}\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="crumble", description="deserialisation blob triage (read-only)")
    p.add_argument("blob", nargs="?", help="the blob, or '-' / omit to read stdin")
    p.add_argument("--file", help="read the blob from a file")
    p.add_argument("--generator", help="ASP.NET __VIEWSTATEGENERATOR value, if you have it")
    p.add_argument("--encrypted", action="store_true", help="treat ViewState as encrypted (__VIEWSTATEENCRYPTED present)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-colour", action="store_true", help="disable ANSI colour")
    args = p.parse_args(argv)

    blob = _read_input(args)
    if not blob.strip():
        sys.exit("error: no input. Pass a blob, --file, or pipe via stdin.")

    norm = normalize(blob)
    fmt, conf, reason = detect(norm)
    encrypted = args.encrypted or (b"__VIEWSTATEENCRYPTED" in blob)
    analysis = analyze(fmt, norm, generator=args.generator, encrypted=encrypted)
    verdict = triage(analysis)

    if args.json:
        print(json.dumps({
            "encoding": norm.layers, "bytes": len(norm.data),
            "format": fmt, "confidence": conf, "reason": reason,
            "summary": analysis.summary, "classes": analysis.classes,
            "danger": analysis.danger, "notes": analysis.notes, "details": analysis.details,
            "code_exec_capable": analysis.code_exec_capable, "truncated": analysis.truncated,
            "verdict": {"severity": verdict.severity, "headline": verdict.headline,
                        "next_step": verdict.next_step},
        }, indent=2))
    else:
        _print_report(norm, fmt, conf, reason, analysis, verdict, args.no_colour)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
