"""crumble — deserialisation blob triage.

Paste it a captured serialised blob (from a parameter, cookie, or body) and it
tells you the format, decodes the structure, and gives a triage verdict: is this
worth attacking, and roughly how?

Hard safety line: crumble NEVER deserialises or executes the blob, and it does
NOT generate gadget chains. It parses bytes structurally and assesses — that's
it. Decode and judge; weaponising is a separate, deliberate step done elsewhere.

Part of the Biscuit family. Companion to crumbtrail (which flags the sink;
crumble triages the blob you pulled out of it).
"""

__version__ = "0.1.0"
__all__ = ["normalize", "detect", "analyze", "triage"]

from .detect import normalize, detect
from .analyzers import analyze
from .triage import triage
