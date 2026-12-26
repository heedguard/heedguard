"""Tests for tools/thirdparty.py. Run: python3 -m unittest discover -s tools/tests"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import thirdparty as tp  # noqa: E402

VERSION_M = "heedguard: go1.27.5\n\tpath\tx/cmd\n\tmod\tx\t(devel)\t\n\tdep\tex.org/a\tv1.2.0\th1:x=\n\tdep\tex.org/a/b\tv0.1.0\th1:y=\n"


class ThirdPartyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.vendor = tmp.name

    def write(self, path, text):
        full = os.path.join(self.vendor, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    def test_linked_reads_only_dependencies(self):
        self.assertEqual(tp.linked(VERSION_M), {"ex.org/a": "v1.2.0", "ex.org/a/b": "v0.1.0"})

    def test_every_text_goes_once_under_its_module(self):
        self.write("ex.org/a/LICENSE", "license of a")
        self.write("ex.org/a/LICENSE.docs", "license of the docs")
        self.write("ex.org/a/NOTICE", "notice of a")
        self.write("ex.org/a/sub/COPYING", "copying of sub")
        self.write("ex.org/a/license.go", "package a")
        self.write("ex.org/a/b/LICENSE", "license of b")
        out = tp.render(self.vendor, tp.linked(VERSION_M), "1.27.5", "license of go")
        for text in ("license of go", "license of a", "notice of a", "copying of sub", "license of b"):
            self.assertEqual(out.count(text), 1, text)
        self.assertNotIn("license of the docs", out)
        self.assertNotIn("package a", out)
        self.assertLess(out.index("copying of sub"), out.index("ex.org/a/b v0.1.0"))
        self.assertLess(out.index("ex.org/a/b v0.1.0"), out.index("license of b"))

    def test_a_module_without_license_fails(self):
        self.write("ex.org/a/NOTICE", "notice of a")
        with self.assertRaisesRegex(ValueError, "ex.org/a: no license file"):
            tp.render(self.vendor, {"ex.org/a": "v1.2.0"}, "1.27.5", "go")


if __name__ == "__main__":
    unittest.main()
