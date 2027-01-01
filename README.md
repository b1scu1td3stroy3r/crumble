# crumble

[![tests](https://github.com/b1scu1td3stroy3r/crumble/actions/workflows/tests.yml/badge.svg)](https://github.com/b1scu1td3stroy3r/crumble/actions/workflows/tests.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25457171.svg)](https://doi.org/10.5281/zenodo.25457171)

**[Try it in your browser](https://b1scu1td3stroy3r.github.io/crumble/)**: nothing to install, and your blob stays in the tab.

![crumble identifies a Python pickle that would run a shell command and rates it critical](https://raw.githubusercontent.com/b1scu1td3stroy3r/crumble/master/docs/crumble.gif)

Deserialisation blob triage. Part of the Biscuit family — companion to
[crumbtrail](https://github.com/b1scu1td3stroy3r/crumbtrail) (crumbtrail flags the
sink; crumble triages the blob you pulled out of it).

Paste it a captured serialised blob — from a parameter, cookie, or body — and it
tells you the **format**, decodes the **structure**, and gives a **triage verdict**:
is this worth attacking, and roughly how? It turns "that looks serialised" into
"that one's worth an hour."

## Safety line (the whole point of a triage tool)

crumble **never deserialises or executes** the blob, and it **does not generate
gadget chains**. Every analyzer parses bytes structurally — the Python path uses
`pickletools.genops`, which disassembles opcodes without running them — so pointing
it at a hostile blob is safe. Decode and judge; weaponising is a separate,
deliberate step done elsewhere.

## Install

```bash
pipx install crumble-triage
```

The package is called `crumble-triage`, and the command is `crumble`.

Or run it straight from a clone. It's pure standard library, so there's nothing else to install:

```bash
git clone https://github.com/b1scu1td3stroy3r/crumble && cd crumble
python -m crumble --help
```

Needs Python 3.10+.

## Use

```bash
crumble '<blob>'                      # positional
crumble --file capture.bin            # from a file (bytes or text)
echo '<blob>' | crumble -             # from stdin
crumble '<viewstate>' --generator CA0B0334 --json
```

Input can be base64 / hex / URL-encoded, gzip / zlib compressed, or raw — crumble
peels the layers first and tells you which it found. Each compressed layer is
capped at 4 MB once unpacked, so a zip bomb can't take your machine down.

### Example

```
$ crumble 'gASV...'   # a captured pickle
format   : pickle  (90% — pickle protocol 4 opcode (0x80))
structure: 15 opcodes; invokes REDUCE; 1 global(s) referenced
classes  : posix.system
danger   :
    ![ call opcode + dangerous global = arbitrary code on load
    ![ references posix.system

VERDICT [CRITICAL] Python pickle that invokes a dangerous global — arbitrary code on unpickle.
next     : If the server unpickles this input, it's RCE. Confirm the sink deserialises untrusted data.
```

## Formats

| format | detection | what it decodes | exploitability signal |
|---|---|---|---|
| **Python pickle** | `0x80` proto / text framing | full opcode disassembly (`pickletools`) | call opcodes (REDUCE/INST/NEWOBJ) + dangerous globals (`os.system`, `subprocess`, …) |
| **PHP** `serialize()` | `O:`/`a:`/`s:` grammar | recursive object/array tree | instantiated classes → object-injection / POP chain |
| **Java** | `0xACED` magic / JSF ViewState | class & field name extraction | known gadget libraries (Commons-Collections, TemplatesImpl, Spring, ROME, Groovy, …) |
| **.NET BinaryFormatter** | `00 01 00 00 00` header | type references | BinaryFormatter is gadget-rich by design |
| **.NET ViewState** | `0xFF01` LosFormatter marker | type graph | RCE iff MAC off / machineKey known |
| **Ruby Marshal** | `0x0408` magic | symbol/class names (heuristic) | known gadget classes (Gem::*, ActiveSupport, ERB) |
| **node-serialize** | `_$$ND_FUNC$$_` marker | embedded function | `unserialize()` executes the IIFE |

## ASP.NET ViewState assessment

ViewState is only RCE when the MAC is off or you know the `machineKey`, so crumble
focuses there. For a `__VIEWSTATE` blob it:

- detects **encryption** (`__VIEWSTATEENCRYPTED`, or `--encrypted`) → MEDIUM, because
  you need the key before anything else;
- scans for an **embedded BinaryFormatter** graph inside the ViewState → CRITICAL;
- lists the **candidate trailing MAC bytes** for each HMAC size (SHA1=20, SHA256=32,
  SHA384=48, SHA512=64, MD5=16) — only one is real, and only if MAC is on;
- tells you the **differential test** to settle it: flip the last byte and resend —
  `Validation of viewstate MAC failed` (HTTP 500) means MAC on; a normal render means
  MAC off (your opening).

Pass `--generator <value>` with the `__VIEWSTATEGENERATOR` field; it's needed (with a
recovered key) to forge a signed ViewState. crumble stops at assessment — the forging
step is deliberately out of scope.

## Severity ladder

`none → low → medium → high → critical`. A verdict reflects what the blob *is* plus
whether the format is unsafe by design — not a promise that your target's sink is
reachable. crumble always nudges you to **confirm the sink** deserialises untrusted
input, because that's the half it can't see.

## Corpus

`corpus/` holds labelled sample blobs with a `manifest.json` recording the
format and severity crumble is expected to report for each. The Python, PHP,
Ruby and Java samples are generated from real serialisers; the rest are marked
`origin: synthetic`. Regenerate them (with whatever runtimes you have) via:

```bash
python corpus/generate.py
```

It's the ground truth: `tests/test_corpus.py` runs crumble over the whole
corpus on every push, so a regression on a real-world blob fails CI. Adding a
sample for a format or edge case crumble gets wrong is the most useful PR you
can send.

## Tests

```bash
python -m unittest discover -s tests
```

One builds a hostile pickle and checks crumble never runs it; another replays
the entire corpus against its recorded verdicts.

## Extending

Add a format: a detector branch in `detect.py`, an `analyze_*` in `analyzers.py`
(return an `Analysis`), a dispatch line, and a verdict branch in `triage.py`.
Gadget keyword tables live at the top of each analyzer.

---
Read-only analysis only. Use on blobs from systems you're authorised to test.
