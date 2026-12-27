import importlib.util
import json
import os
import re
import tempfile
import unittest
from unittest import mock

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("verifyrelease", os.path.join(TOOLS, "verifyrelease.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

SHA = "a" * 64
with open(os.path.join(TOOLS, "cask/heedguard.rb.in")) as f:
    TEMPLATE = f.read()
CASK = TEMPLATE.replace("@VERSION@", "0.2.0").replace("@SHA256@", SHA).replace("@URL@", v.URL)
DISABLED = re.sub(r'^(  homepage "[^"]+"\n)', r'\1\n  disable! date: "2027-01-02", because: "was withdrawn (see x)"\n', CASK, flags=re.M)


def releases(latest="0.2.0", withdrawn=()):
    doc = {"kind": "heedguard-releases", "schema_version": 1, "updated": "2027-01-01T00:00:00Z", "withdrawn": list(withdrawn)}
    if latest:
        doc["latest"] = latest
    return json.dumps(doc)


class Tap(unittest.TestCase):
    def judge(self, cask, rel):
        return v.judge_tap(cask, rel, ["an older template", TEMPLATE])

    def bad(self, cask, rel, why):
        with self.assertRaisesRegex(v.Mismatch, why):
            self.judge(cask, rel)

    def test_good(self):
        self.assertEqual(self.judge(CASK, releases()), ("0.2.0", SHA))
        self.assertEqual(self.judge(CASK, releases(withdrawn=["0.1.9"])), ("0.2.0", SHA))

    def test_nothing_published(self):
        self.assertIsNone(self.judge(None, None))
        self.bad(None, releases(), "no cask")

    def test_disabled(self):
        self.assertNotEqual(DISABLED, CASK)
        self.assertIsNone(self.judge(DISABLED, releases(None, ["0.2.0"])))
        self.bad(DISABLED, releases(), "disabled")

    def test_changed_cask(self):
        for old, new in [("heedguard/heedguard/releases", "heedguardd/heedguard/releases"),
                         ('  app "HeedGuard.app"\n', '  app "HeedGuard.app"\n  postflight { system "true" }\n'),
                         ("\nend\n", "\nend\nsystem 'true'\n")]:
            self.assertIn(old, CASK)
            self.bad(CASK.replace(old, new), releases(), "not one that")
        self.bad(CASK.replace(SHA, "short"), releases(), "no valid version")
        self.bad(CASK.replace('"0.2.0"', '"../0.2.0"'), releases(), "no valid version")

    def test_releases(self):
        self.bad(CASK, None, "no releases.json")
        self.bad(CASK, "[]", "not valid")
        self.bad(CASK, "{", "not valid")
        self.bad(CASK, releases("0.3.0"), "says 0.3.0")
        self.bad(CASK, releases(withdrawn=["0.2.0"]), "withdrawn")

    def test_url_is_the_one_write_sh_uses(self):
        with open(os.path.join(TOOLS, "cask/write.sh")) as f:
            self.assertIn(v.URL.replace("HeedGuard-", "$base-"), f.read())


class Files(unittest.TestCase):
    def verify(self, folder, **fakes):
        """verify() with the checks that need a Mac or GitHub replaced."""
        said = []
        names = ("check_provenance", "extract", "check_signature", "check_notarized", "check_same")
        with mock.patch.multiple(v, **{n: fakes.get(n, mock.Mock(return_value=None)) for n in names}):
            return v.verify("0.2.0", fakes.get("want"), folder, folder, said.append), said

    def folder(self, tmp):
        for name in ("HeedGuard-0.2.0.zip", "HeedGuard-0.2.0-unsigned.zip"):
            path = os.path.join(tmp, name)
            with open(path, "w") as f:
                f.write(name)
            with open(path + ".sha256", "w") as f:
                f.write(f"{v.sha256(path)}  {name}\n")

    def test_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.folder(tmp)
            self.assertTrue(self.verify(tmp)[0])
            self.assertFalse(self.verify(tmp, want=SHA)[0])
            with open(os.path.join(tmp, "HeedGuard-0.2.0.zip"), "a") as f:
                f.write("x")
            ok, said = self.verify(tmp)
            self.assertFalse(ok)
            self.assertEqual(len([s for s in said if s.startswith("FAIL")]), 1)

    def test_unreachable(self):
        down = mock.Mock(side_effect=v.Unreachable("down"))
        with tempfile.TemporaryDirectory() as tmp:
            self.folder(tmp)
            with self.assertRaises(v.Unreachable):
                self.verify(tmp, check_provenance=down)
            # What failed is not hidden by what could not be checked.
            self.assertFalse(self.verify(tmp, want=SHA, check_provenance=down)[0])


if __name__ == "__main__":
    unittest.main()
