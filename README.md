# crumble

Found something that looks serialised in a cookie, parameter or request body?
Paste it in. crumble tells you what it is, what's inside and whether it's worth
your time. **It never runs the blob.**

It reads Python pickle, PHP, Java, .NET, Ruby and Node.

[![tests](https://github.com/b1scu1td3stroy3r/crumble/actions/workflows/tests.yml/badge.svg)](https://github.com/b1scu1td3stroy3r/crumble/actions/workflows/tests.yml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25457171.svg)](https://doi.org/10.5281/zenodo.25457171)

**[Try it in your browser](https://b1scu1td3stroy3r.github.io/crumble/)**: nothing to install, and your blob stays in the tab.

![crumble identifies a Python pickle that would run a shell command and rates it critical](https://raw.githubusercontent.com/b1scu1td3stroy3r/crumble/master/docs/crumble.gif)

It's for bug bounty, pentests and CTFs, for that moment when you've got a blob and
need to know if it deserves the next hour.

## Is it safe to paste in something hostile?

Yes. crumble never deserialises or runs the blob, it only reads the bytes. For
pickle it uses Python's `pickletools.genops`, which lists the instructions without
carrying them out. [One of the tests](tests/test_crumble.py) builds a hostile
pickle and checks it never runs.

It doesn't build gadget chains or payloads either. It tells you what you've got,
and what you do next is up to you.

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

Input can be base64 / hex / URL-encoded, gzip / bz2 / xz / zlib compressed, or raw — crumble
peels the layers first and tells you which it found. Each compressed layer is
capped at 4 MB once unpacked, so a zip bomb can't take your machine down.

### Example

This is a real pickle that would run `id` if anything loaded it. Copy it and try it:

```
$ crumble gASVHQAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSFlFKULg==
encoding : base64  (40 bytes)
format   : pickle  (90% — pickle protocol 4 opcode (0x80))
structure: 15 opcodes; invokes REDUCE; 1 global(s) referenced
classes  : posix.system
danger   :
    ![ call opcode + dangerous global = arbitrary code on load
    ![ references posix.system

VERDICT [CRITICAL] Python pickle that invokes a dangerous global — arbitrary code on unpickle.
next     : If the server unpickles this input, it's RCE. Confirm the sink deserialises untrusted data.
```

## Check pull requests automatically

[crumble check](https://github.com/marketplace/actions/crumble-check) is a GitHub Action that
runs crumble on the files in a pull request. It leaves one comment saying what it found, and
fails the check if something is critical.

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
format and severity crumble is expected to report for each. The Python, PHP and
Ruby samples and one of the Java ones come from the real serialisers. The rest are
made by hand and marked `origin: synthetic`. Regenerate them (with whatever
runtimes you have) via:

```bash
python corpus/generate.py
```

It's the ground truth: `tests/test_corpus.py` runs crumble over the whole
corpus on every push, so if a verdict changes by accident, CI fails.

## Tests

```bash
python -m unittest discover -s tests
```

One builds a hostile pickle and checks crumble never runs it; another replays
the entire corpus against its recorded verdicts.

## Help out

**Got a blob crumble gets wrong?** [Open an issue](https://github.com/b1scu1td3stroy3r/crumble/issues/new)
or send a PR that adds it to the corpus. That's the most useful thing you can do.
Please take out anything private first, like session data or a target's name.

There are also some [good first issues](https://github.com/b1scu1td3stroy3r/crumble/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22),
each with an example and where to start.

To add a format, you need: a detector branch in `detect.py`, an `analyze_*` in `analyzers.py`
(return an `Analysis`), a dispatch line, and a verdict branch in `triage.py`.
Gadget keyword tables live at the top of each analyzer.

## More from the biscuit tin

- [crumbtrail](https://github.com/b1scu1td3stroy3r/crumbtrail) finds the places worth looking at. crumble reads what you pull out of them.
- [gingernut](https://github.com/b1scu1td3stroy3r/gingernut) replays one user's requests as another, to catch broken access control.

---
Only use it on blobs from systems you're allowed to test.
