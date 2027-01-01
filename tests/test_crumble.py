"""Tests for crumble. Standard library only: python -m unittest"""

import base64
import bz2
import collections
import gzip
import io
import json
import lzma
import os
import pickle
import runpy
import subprocess
import sys
import tempfile
import time
import timeit
import unittest
import zlib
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


class Compressed(unittest.TestCase):
    """gzip and zlib layers are unpacked, within a limit."""

    HOSTILE = pickle.dumps(Calls(os.system, "id"), 4)

    def test_compressed_pickle_is_still_critical(self):
        packed = {"gzip": gzip.compress(self.HOSTILE), "zlib": zlib.compress(self.HOSTILE),
                  "bz2": bz2.compress(self.HOSTILE), "xz": lzma.compress(self.HOSTILE)}
        for name, data in packed.items():
            for blob, layers in ((data, [name]), (b64(data), ["base64", name]),
                                 (data.hex(), ["hex", name]),
                                 (quote(b64(data), safe=""), ["url", "base64", name])):
                with self.subTest(layers=layers):
                    norm, analysis, verdict = assess(blob)
                    self.assertEqual(norm.layers, layers)
                    self.assertEqual(analysis.format, "pickle")
                    self.assertEqual(verdict.severity, "critical")

    def test_base64_inside_gzip(self):
        norm, _, verdict = assess(gzip.compress(b64(self.HOSTILE).encode()))
        self.assertEqual(norm.layers, ["gzip", "base64"])
        self.assertEqual(verdict.severity, "critical")

    def test_trailing_whitespace_byte_is_part_of_the_checksum(self):
        # Stripping raw input would eat the last byte of these streams.
        for n in range(256):
            data = zlib.compress(b"\x80\x04N." + bytes([n]))
            if data[-1:].isspace():
                break
        else:
            self.fail("no zlib stream ending in whitespace found")
        self.assertEqual(normalize(data).layers, ["zlib"])

    def test_streams_joined_end_to_end_are_all_read(self):
        # Python's gzip, bz2 and lzma all read straight through the join.
        first, rest = self.HOSTILE[:9], self.HOSTILE[9:]
        for name, pack in (("gzip", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)):
            with self.subTest(name=name):
                norm, _, verdict = assess(pack(first) + pack(rest))
                self.assertEqual(norm.layers, [name])
                self.assertEqual(verdict.severity, "critical")
        norm, _, _ = assess(gzip.compress(first) + b"\x00" * 9 + gzip.compress(rest))
        self.assertEqual(norm.data, self.HOSTILE)

    def test_lots_of_tiny_streams_dont_take_forever(self):
        start = time.monotonic()
        normalize(gzip.compress(b"a") * 100_000)
        self.assertLess(time.monotonic() - start, 10)

    def test_bomb_is_capped_and_says_so(self):
        bomb = gzip.compress(b"\x00" * (20 * 1024 * 1024))
        norm = normalize(bomb)
        self.assertEqual(len(norm.data), 4 * 1024 * 1024)
        self.assertEqual(norm.layers, ["gzip (first 4 MB only)"])

    def test_cut_off_gzip_is_read_as_far_as_it_goes(self):
        data = gzip.compress(self.HOSTILE)[:-8]  # no checksum or length
        norm, _, verdict = assess(data)
        self.assertEqual(norm.layers, ["gzip (cut short)"])
        self.assertEqual(verdict.severity, "critical")

    def test_corrupt_or_lookalike_data_is_left_alone(self):
        for data in (b"\x1f\x8b\x08" + b"\xff" * 20, b"x\x9c" + b"\xff" * 20, b"x^2 + y^2"):
            with self.subTest(data=data):
                self.assertEqual(normalize(data).layers, ["raw"])

    def test_unknown_contents_still_report_the_compression(self):
        norm = normalize(b64(gzip.compress(b"just some text, nothing serialised")))
        self.assertEqual(norm.layers, ["base64", "gzip"])
        self.assertEqual(norm.data, b"just some text, nothing serialised")


class SeveralPickles(unittest.TestCase):
    """One file can hold several pickles, and a program can load them all."""

    HOSTILE = pickle.dumps(Calls(os.system, "id"), 4)

    def severity(self, data):
        return assess(data)[2].severity

    def test_a_dangerous_one_is_found_wherever_it_is(self):
        fine = pickle.dumps({"a": 1}, 4)
        for label, data in {
            "second": fine + self.HOSTILE,
            "after one with no header": fine + b"N." + self.HOSTILE,
            "text protocol": fine + pickle.dumps(Calls(os.system, "id"), 0),
            "cut short": fine + self.HOSTILE[:-1],
        }.items():
            with self.subTest(label):
                self.assertEqual(self.severity(data), "critical")

    def test_raw_data_after_the_last_one_is_not_a_false_alarm(self):
        raw = bytes(range(256)) * 20
        _, analysis, verdict = assess(pickle.dumps({"a": 1}, 2) * 3 + raw)
        self.assertEqual(verdict.severity, "medium")
        self.assertIn("3 pickles in a row", analysis.summary)
        self.assertFalse(analysis.truncated)


class DangerousOrNot(unittest.TestCase):
    def test_plain_python_types_are_not_critical(self):
        for value in (range(3), {1, 2}, 1j, bytearray(b"x"), collections.defaultdict(list)):
            for protocol in range(5):
                with self.subTest(value=value, protocol=protocol):
                    self.assertNotEqual(assess(pickle.dumps(value, protocol))[2].severity, "critical")

    def test_other_ways_to_run_code_are_critical(self):
        for fn in (eval, exec, getattr, __import__, runpy.run_path, timeit.timeit):
            with self.subTest(fn=fn):
                self.assertEqual(assess(pickle.dumps(Calls(fn, "x")))[2].severity, "critical")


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
