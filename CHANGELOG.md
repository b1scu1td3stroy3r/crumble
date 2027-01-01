# Changelog

## Unreleased

Added

- bz2 and xz layers are unpacked, with the same 4 MB limit as gzip and zlib.

Fixed

- Only the first pickle in a file was read, so a harmless one could hide a
  dangerous one after it. Every pickle is read now.
- Only the first part was read when gzip files were joined end to end.
- Ordinary pickles that use a plain Python type, such as `range`, `set` or
  `defaultdict(list)`, were rated critical. They're now rated high, like other
  pickles that build objects.
- `runpy`, `marshal`, `timeit`, `webbrowser` and other modules that can run code
  are now treated as dangerous, and so are their submodules.

## 0.5.0

Added

- gzip and zlib layers are unpacked, so a compressed blob such as base64 over
  gzip over pickle gets a real verdict instead of "unknown". Each layer is capped
  at 4 MB once unpacked, so a zip bomb can't exhaust memory.
- Two compressed samples in the corpus.
- On PyPI: `pipx install crumble-triage`.

## 0.4.0

Added

- Labelled corpus (`corpus/`): 12 samples with a `manifest.json` recording the
  format and severity crumble should report for each. Python, PHP, Ruby and
  Java samples are generated from real serialisers by `corpus/generate.py`;
  the rest are clearly marked `origin: synthetic`.
- Corpus ground-truth test, run on every push — a regression on any real-world
  blob now fails CI, not just the hand-written unit samples.

## 0.3.0

Added

- Browser version: paste a blob and get the same verdict, with nothing to install.
- Test suite, run on every push.
- `pip install`, so the `crumble` command in the docs now exists.
- MIT licence.

Fixed

- Base64 without its `=` padding crashed crumble.
- Hex input was read as base64 and reported as unknown.
- Blobs wrapped more than once, such as base64 inside base64, weren't unwrapped.
- A blob was decoded along with its `__VIEWSTATE=` field name, which corrupted it.
- Pickle: names reused through the memo showed as `?`, and the `INST` opcode's target was missed.
- PHP: objects nested more than 60 levels deep were skipped without warning. References, enums and custom-serialised objects now parse.
- Java: any class name containing "rome", such as `Chrome`, was flagged as the ROME gadget.
- Raw binary piped through stdin could crash crumble.

## 0.2.0

- ViewState MAC and BinaryFormatter assessment.

## 0.1.0

- First version.
