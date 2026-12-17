"""Triage verdict — turn an Analysis into a severity + a one-line "worth it?".

This is assessment only: what the blob *is* and whether it's likely exploitable.
It does not tell you how to build the exploit — that's a separate, deliberate step.
"""

from __future__ import annotations

from dataclasses import dataclass

from .analyzers import Analysis

# severity ladder
NONE, LOW, MEDIUM, HIGH, CRITICAL = "none", "low", "medium", "high", "critical"


@dataclass
class Verdict:
    severity: str
    headline: str
    next_step: str


def triage(a: Analysis) -> Verdict:
    if a.format == "unknown":
        return Verdict(NONE, "Not a recognised serialised blob.",
                       "If you expected serialisation, check it isn't double-encoded or truncated.")

    if a.format == "pickle":
        if a.code_exec_capable and a.danger:
            return Verdict(CRITICAL,
                           "Python pickle that invokes a dangerous global — arbitrary code on unpickle.",
                           "If the server unpickles this input, it's RCE. Confirm the sink deserialises untrusted data.")
        if a.code_exec_capable:
            return Verdict(HIGH, "Pickle with call opcodes (REDUCE/INST/NEWOBJ) — code-exec capable.",
                           "Any attacker-controlled pickle reaching a load() is RCE regardless of current payload.")
        return Verdict(MEDIUM, "Pickle data with no call opcodes seen.",
                       "Still dangerous if the server unpickles untrusted input — pickle is unsafe by design.")

    if a.format == "node-serialize":
        return Verdict(CRITICAL, "node-serialize function payload — unserialize() executes it.",
                       "If this value hits node-serialize unserialize(), it's RCE.")

    if a.format == "java":
        if a.danger:
            return Verdict(CRITICAL, "Java serialised stream containing a KNOWN gadget library.",
                           "High-value: a documented chain likely applies. Confirm the endpoint deserialises this input.")
        return Verdict(HIGH, "Java serialised stream — deserialisation sink, no known gadget matched.",
                       "Worth time: gadget may be custom or in a lib crumble doesn't fingerprint. Map the classpath.")

    if a.format == "dotnet-binaryformatter":
        return Verdict(CRITICAL, "BinaryFormatter stream — gadget-rich and unsafe by design.",
                       "If an endpoint BinaryFormatter.Deserialize()s this, it's RCE. Confirm the sink.")

    if a.format == "dotnet-viewstate":
        if a.details.get("encrypted"):
            return Verdict(MEDIUM, "Encrypted ASP.NET ViewState — blocked until you have the machineKey.",
                           "Recover the machineKey (web.config leak, source, default/sample keys); encryption stops you without it.")
        if a.details.get("embedded_binaryformatter"):
            return Verdict(CRITICAL, "ViewState embedding a BinaryFormatter graph.",
                           "If MAC is off or the machineKey is known, this is RCE. Run the differential MAC test (flip last byte).")
        return Verdict(HIGH, "ASP.NET ViewState — RCE iff MAC is off or the machineKey is known.",
                       "Differential-test EnableViewStateMac (flip the last byte, resend) and hunt a leaked machineKey. "
                       "crumble lists the candidate MAC bytes to check against.")

    if a.format == "php":
        if a.danger:
            return Verdict(HIGH, "PHP serialised object(s) — object-injection candidate.",
                           "Look for a POP chain among the named classes reachable from the unserialize() sink.")
        return Verdict(LOW, "PHP serialised plain data (no objects).",
                       "Low value unless you can smuggle an O: object the app will instantiate.")

    if a.format == "ruby-marshal":
        if a.danger:
            return Verdict(HIGH, "Ruby Marshal with a known gadget class.",
                           "Marshal.load on untrusted input + this class = likely RCE.")
        return Verdict(MEDIUM, "Ruby Marshal stream.",
                       "Marshal.load is unsafe on untrusted input regardless — confirm the sink.")

    return Verdict(LOW, f"{a.format}: decoded, no strong exploitability signal.",
                   "Review the structure manually.")
