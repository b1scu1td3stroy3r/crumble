"""Tests for crumble. Standard library only: python -m unittest"""

import base64
import io
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import quote

from crumble import analyze, detect, normalize, triage
from crumble.cli import main

ROOT = Path(__file__).resolve().parents[1]


class Calls:
    """Pickles to 'call fn(*args)'. Built here, never loaded."""

    def __init__(self, fn, *args):
        self.fn, self.args = fn, args

    def __reduce__(self):
        return self.fn, self.args


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def assess(blob, **kw):
    norm = normalize(blob)
    fmt, _, _ = detect(norm)
    analysis = analyze(fmt, norm, **kw)
    return norm, analysis, triage(analysis)


PICKLE = pickle.dumps(Calls(os.system, "id"), 4)
JAVA = b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07\xda\xc1\xc3\x16`\xd1\x03\x00\x00xp"
PHP = 'O:4:"User":1:{s:4:"name";s:5:"terry";}'
NODE = '{"x":"_$$ND_FUNC$$_function (){ return 1 }()"}'
VIEWSTATE = b"\xff\x01\x0f\x05\x0a" + b"x" * 80
BINARYFORMATTER = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
RUBY = b"\x04\x08o:\x15Gem::Requirement\x00"


class Safety(unittest.TestCase):
    def test_hostile_pickle_is_never_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "executed")
            blob = pickle.dumps(Calls(os.mkdir, marker))
            assess(b64(blob))
            self.assertFalse(os.path.exists(marker))
            pickle.loads(blob)  # control: the payload really does fire when loaded
            self.assertTrue(os.path.exists(marker))


class Detection(unittest.TestCase):
    def test_every_format_in_every_wrapper(self):
        samples = {
            "pickle": PICKLE, "java": JAVA, "php": PHP.encode(), "node-serialize": NODE.encode(),
            "dotnet-viewstate": VIEWSTATE, "dotnet-binaryformatter": BINARYFORMATTER, "ruby-marshal": RUBY,
        }
        wrappers = {
            "raw bytes": lambda d: d,
            "latin-1 text": lambda d: d.decode("latin-1"),
            "base64": b64,
            "unpadded base64": lambda d: b64(d).rstrip("="),
            "url-safe base64": lambda d: base64.urlsafe_b64encode(d).decode(),
            "hex": bytes.hex,
            "upper-case 0x hex": lambda d: "0x" + d.hex().upper(),
            "url-encoded base64": lambda d: quote(b64(d), safe=""),
            "double base64": lambda d: b64(b64(d).encode()),
        }
        for fmt, data in samples.items():
            for name, wrap in wrappers.items():
                with self.subTest(format=fmt, wrapper=name):
                    norm = normalize(wrap(data))
                    self.assertEqual(detect(norm)[0], fmt)
                    self.assertEqual(norm.data, data)

    def test_viewstate_is_taken_out_of_its_form_field(self):
        body = "a=1&__VIEWSTATE=" + quote(b64(VIEWSTATE), safe="") + "&b=2"
        norm = normalize(body)
        self.assertEqual(detect(norm)[0], "dotnet-viewstate")
        self.assertEqual(norm.data, VIEWSTATE)

    def test_ordinary_text_is_unknown(self):
        for text in ("hello world", "passwords", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "deadbeef", "%%%", "é"):
            with self.subTest(text=text):
                _, analysis, verdict = assess(text)
                self.assertEqual((analysis.format, verdict.severity), ("unknown", "none"))


class Pickle(unittest.TestCase):
    def test_dangerous_call_is_critical_in_every_protocol(self):
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            with self.subTest(protocol=proto):
                _, analysis, verdict = assess(b64(pickle.dumps(Calls(os.system, "id"), proto)))
                self.assertEqual(verdict.severity, "critical")
                self.assertIn(f"{os.system.__module__}.system", analysis.classes)

    def test_plain_data_is_medium(self):
        self.assertEqual(assess(b64(pickle.dumps({"a": 1})))[2].severity, "medium")

    def test_module_name_reused_through_the_memo(self):
        _, analysis, _ = assess(b64(pickle.dumps([os.popen, os.getenv], 4)))
        self.assertEqual(analysis.classes, ["os.popen", "os.getenv"])

    def test_inst_opcode(self):
        _, analysis, verdict = assess(b"(S'id'\nios\nsystem\n.")
        self.assertEqual(analysis.classes, ["os.system"])
        self.assertEqual(verdict.severity, "critical")

    def test_truncated_stream_still_reports(self):
        _, analysis, _ = assess(b64(PICKLE[:-6]))
        self.assertTrue(analysis.truncated)
        self.assertTrue(analysis.classes)


class Php(unittest.TestCase):
    def test_object_is_high_and_named(self):
        _, analysis, verdict = assess(PHP)
        self.assertEqual((analysis.classes, verdict.severity), (["User"], "high"))

    def test_plain_array_is_low(self):
        self.assertEqual(assess('a:1:{s:1:"a";i:1;}')[2].severity, "low")

    def test_references_and_custom_objects(self):
        _, analysis, _ = assess('a:3:{i:0;O:1:"A":0:{}i:1;R:2;i:2;C:1:"B":3:{xyz}}')
        self.assertEqual(analysis.classes, ["A", "B"])
        self.assertFalse(analysis.truncated)

    def test_deep_nesting_cannot_hide_an_object(self):
        blob = "a:1:{i:0;" * 3000 + 'O:4:"Evil":0:{}' + "}" * 3000
        _, analysis, verdict = assess(blob)
        self.assertTrue(analysis.truncated)
        self.assertEqual((analysis.classes, verdict.severity), (["Evil"], "high"))


class Java(unittest.TestCase):
    def test_known_gadget_is_critical(self):
        blob = JAVA + b"\x00\x3aorg.apache.commons.collections.functors.InvokerTransformer"
        self.assertEqual(assess(b64(blob))[2].severity, "critical")

    def test_no_gadget_is_high(self):
        _, analysis, verdict = assess(b64(JAVA))
        self.assertIn("java.util.HashMap", analysis.classes)
        self.assertEqual(verdict.severity, "high")

    def test_chrome_is_not_the_rome_gadget(self):
        self.assertEqual(assess(JAVA + b"com.example.ChromeProfile")[1].danger, [])


class DotNet(unittest.TestCase):
    def test_viewstate_ladder(self):
        blob = b64(VIEWSTATE)
        self.assertEqual(assess(blob)[2].severity, "high")
        self.assertEqual(assess(blob, encrypted=True)[2].severity, "medium")
        self.assertEqual(assess(b64(VIEWSTATE + BINARYFORMATTER))[2].severity, "critical")

    def test_mac_candidates_are_the_trailing_bytes(self):
        macs = assess(b64(VIEWSTATE))[1].details["mac_candidates"]
        self.assertEqual(macs["HMAC-SHA1"], VIEWSTATE[-20:].hex())

    def test_binaryformatter_is_critical(self):
        self.assertEqual(assess(b64(BINARYFORMATTER))[2].severity, "critical")


class OtherFormats(unittest.TestCase):
    def test_ruby(self):
        self.assertEqual(assess(b64(RUBY))[2].severity, "high")
        self.assertEqual(assess(b64(b"\x04\x08[\x07i\x06i\x07i\x08"))[2].severity, "medium")

    def test_node_serialize(self):
        self.assertEqual(assess(b64(NODE.encode()))[2].severity, "critical")


class Cli(unittest.TestCase):
    def test_json_output(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main([b64(PICKLE), "--json"]), 0)
        report = json.loads(out.getvalue())
        self.assertEqual((report["format"], report["verdict"]["severity"]), ("pickle", "critical"))

    def test_binary_from_file_and_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.bin"
            path.write_bytes(JAVA)
            for extra, stdin in ((["--file", str(path)], None), (["-"], JAVA)):
                with self.subTest(args=extra[0]):
                    run = subprocess.run([sys.executable, "-m", "crumble", "--json", *extra],
                                         input=stdin, capture_output=True, cwd=ROOT, check=True)
                    self.assertEqual(json.loads(run.stdout)["format"], "java")


if __name__ == "__main__":
    unittest.main()
