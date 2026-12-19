"""Ground-truth corpus test.

Runs crumble over every sample in corpus/manifest.json and asserts the
detected format and triage severity match the recorded label. These blobs
come from real serialisers (Python, PHP, Ruby, Java) plus clearly-labelled
synthetic samples for the formats we don't ship as live payloads.

A regression on any real-world blob fails here — that's the point of the
corpus. Standard library only: python -m unittest.
"""

import json
import unittest
from pathlib import Path

from crumble import analyze, detect, normalize, triage

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
MANIFEST = json.loads((CORPUS / "manifest.json").read_text())


class Corpus(unittest.TestCase):
    def test_manifest_is_not_empty(self):
        self.assertGreaterEqual(len(MANIFEST), 10, "corpus shrank unexpectedly")

    def test_every_sample_matches_its_label(self):
        for entry in MANIFEST:
            with self.subTest(sample=entry["file"]):
                data = (CORPUS / entry["file"]).read_bytes()
                norm = normalize(data)
                fmt = detect(norm)[0]
                self.assertEqual(fmt, entry["format"],
                                 f"{entry['file']}: format drifted")
                verdict = triage(analyze(fmt, norm))
                self.assertEqual(verdict.severity, entry["severity"],
                                 f"{entry['file']}: severity drifted")

    def test_hostile_corpus_samples_are_never_executed(self):
        # Reading every blob through crumble must not run any of them; the
        # critical pickles in the corpus would spawn processes if loaded.
        for entry in MANIFEST:
            data = (CORPUS / entry["file"]).read_bytes()
            norm = normalize(data)
            analyze(detect(norm)[0], norm)  # no exception, no side effect

    def test_each_file_on_disk_is_in_the_manifest(self):
        listed = {e["file"] for e in MANIFEST}
        on_disk = {p.name for p in CORPUS.glob("*.bin")}
        self.assertEqual(on_disk, listed, "corpus/*.bin and manifest.json disagree")


if __name__ == "__main__":
    unittest.main()
