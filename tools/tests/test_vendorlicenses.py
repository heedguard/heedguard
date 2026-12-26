"""Tests for tools/vendorlicenses.py. Run: python3 -m unittest discover -s tools/tests"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import vendorlicenses as vl  # noqa: E402

MIT = "Permission is hereby granted, free of charge, to any person obtaining a copy"
APACHE = "Apache License\n   Version 2.0, January 2004"
BSD3 = "Redistribution and use in source and binary forms ...\nNeither the name of Google Inc. nor"
BSD2 = "Redistribution and use in source and binary forms, with or without modification"
ISC = "Permission to use, copy, modify, and/or distribute this software for any purpose with"
GPL = "GNU GENERAL PUBLIC LICENSE\nVersion 3"
LGPL = "GNU LESSER GENERAL PUBLIC LICENSE"
MPL = "Mozilla Public License Version 2.0"
CCBYSA = "Attribution-ShareAlike 4.0 International"


class ClassifyTests(unittest.TestCase):
    def test_known_texts(self):
        self.assertEqual(vl.classify(MIT), "MIT")
        self.assertEqual(vl.classify(APACHE), "Apache-2.0")
        self.assertEqual(vl.classify(BSD3), "BSD-3-Clause")
        self.assertEqual(vl.classify(BSD2), "BSD-2-Clause")
        self.assertEqual(vl.classify(ISC), "ISC")
        self.assertEqual(vl.classify(GPL), "GPL")
        self.assertEqual(vl.classify(LGPL), "LGPL")
        self.assertEqual(vl.classify(MPL), "MPL-2.0")
        self.assertIsNone(vl.classify("All rights reserved."))

    def test_whitespace_and_case_do_not_matter(self):
        self.assertEqual(vl.classify("PERMISSION is hereby\n  granted, free of\tcharge"), "MIT")


class CheckTests(unittest.TestCase):
    def vendor(self, modules_txt, files):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "modules.txt"), "w", encoding="utf-8") as f:
            f.write(modules_txt)
        for path, text in files.items():
            p = os.path.join(d, path)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(text)
        return d

    def test_allowed_modules_pass(self):
        d = self.vendor(
            "# golang.org/x/sys v0.30.0\n## explicit\ngolang.org/x/sys/unix\n"
            "# github.com/a/b v1.0.0\ngithub.com/a/b\n",
            {"golang.org/x/sys/LICENSE": BSD3, "github.com/a/b/LICENSE.md": MIT},
        )
        self.assertEqual(vl.check(d), [])

    def test_missing_license_fails(self):
        d = self.vendor("# github.com/a/b v1.0.0\n", {"github.com/a/b/b.go": "package b"})
        self.assertEqual(vl.check(d), ["github.com/a/b: no license file"])

    def test_disallowed_and_unknown_fail(self):
        d = self.vendor(
            "# github.com/a/gpl v1.0.0\n# github.com/a/odd v1.0.0\n",
            {"github.com/a/gpl/COPYING": GPL, "github.com/a/odd/LICENSE": "Do what you like."},
        )
        self.assertEqual(
            vl.check(d),
            [
                "github.com/a/gpl/COPYING: GPL is not allowed",
                "github.com/a/odd/LICENSE: unrecognised license is not allowed",
            ],
        )

    def test_every_license_file_must_be_allowed(self):
        d = self.vendor(
            "# github.com/a/dual v1.0.0\n",
            {"github.com/a/dual/LICENSE": MIT, "github.com/a/dual/LICENSE.LGPL": LGPL},
        )
        self.assertEqual(vl.check(d), ["github.com/a/dual/LICENSE.LGPL: LGPL is not allowed"])

    def test_docs_license_only_for_docs_files(self):
        d = self.vendor(
            "# github.com/a/ok v1.0.0\n# github.com/a/bad v1.0.0\n",
            {
                "github.com/a/ok/LICENSE": APACHE,
                "github.com/a/ok/LICENSE.docs": CCBYSA,
                "github.com/a/bad/LICENSE": CCBYSA,
            },
        )
        self.assertEqual(vl.check(d), ["github.com/a/bad/LICENSE: CC-BY-SA-4.0 is not allowed"])

    def test_replacements_use_target_and_skip_local_dirs(self):
        d = self.vendor(
            "# github.com/a/b v1.0.0 => github.com/fork/b v1.0.1\n# github.com/a/c v1.0.0 => ../c\n",
            {"github.com/fork/b/LICENSE": APACHE},
        )
        self.assertEqual(vl.modules(d), ["github.com/fork/b"])
        self.assertEqual(vl.check(d), [])

    def test_main_exit_code(self):
        ok = self.vendor("# github.com/a/b v1.0.0\n", {"github.com/a/b/LICENSE": ISC})
        bad = self.vendor("# github.com/a/b v1.0.0\n", {"github.com/a/b/LICENSE": GPL})
        self.assertEqual(vl.main(["x", ok]), 0)
        with open(os.devnull, "w") as null:
            stderr, sys.stderr = sys.stderr, null
            try:
                self.assertEqual(vl.main(["x", bad]), 1)
            finally:
                sys.stderr = stderr


if __name__ == "__main__":
    unittest.main()
