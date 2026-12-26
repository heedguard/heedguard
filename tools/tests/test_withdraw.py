import json
import os
import subprocess
import sys
import tempfile
import unittest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cask", "withdraw.py")
CASK = """cask "heedguard" do
  version "%s"
  sha256 "abc"

  url "https://example.com/%s.zip"
  homepage "https://example.com"

  app "HeedGuard.app"
end
"""


class Withdraw(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tap = tmp.name
        # A git hook that runs these tests sets GIT_DIR and the like.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        os.mkdir(os.path.join(self.tap, "Casks"))
        self.git("init", "-q")
        for v in ["0.1.0", "0.2.0", "0.3.0"]:
            with open(self.path("Casks/heedguard.rb"), "w") as f:
                f.write(CASK % (v, v))
            self.git("add", "-A")
            self.git("commit", "-q", "-m", v)

    def path(self, p):
        return os.path.join(self.tap, p)

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", *args],
                       cwd=self.tap, env=self.env, check=True, capture_output=True)

    def run_tool(self, *args):
        return subprocess.run([sys.executable, "-I", TOOL, self.tap, *args], env=self.env, capture_output=True, text=True)

    def read(self):
        with open(self.path("Casks/heedguard.rb")) as f:
            cask = f.read()
        with open(self.path("releases.json")) as f:
            return cask, json.load(f)

    def test_back_to_an_earlier_one(self):
        r = self.run_tool("0.3.0", "--to", "0.2.0")
        self.assertEqual(r.returncode, 0, r.stderr)
        cask, doc = self.read()
        self.assertEqual(cask, CASK % ("0.2.0", "0.2.0"))
        self.assertEqual((doc["latest"], doc["withdrawn"]), ("0.2.0", ["0.3.0"]))

    def test_an_old_one_leaves_the_cask(self):
        self.assertEqual(self.run_tool("0.1.0", "--to", "0.3.0").returncode, 0)
        cask, doc = self.read()
        self.assertEqual(cask, CASK % ("0.3.0", "0.3.0"))
        self.assertEqual((doc["latest"], doc["withdrawn"]), ("0.3.0", ["0.1.0"]))

    def test_none_is_safe(self):
        self.assertEqual(self.run_tool("0.1.0", "0.2.0", "0.3.0", "--none").returncode, 0)
        cask, doc = self.read()
        self.assertEqual(cask.count("disable! date:"), 1)
        self.assertNotIn("latest", doc)
        self.assertEqual(doc["withdrawn"], ["0.1.0", "0.2.0", "0.3.0"])

    def test_withdrawn_ones_add_up(self):
        self.run_tool("0.3.0", "--to", "0.2.0")
        self.assertEqual(self.run_tool("0.2.0", "--to", "0.1.0").returncode, 0)
        self.assertEqual(self.read()[1]["withdrawn"], ["0.3.0", "0.2.0"])

    def test_refused(self):
        for args in [["0.3.0"], ["--none"], ["0.3.0", "--to", "0.3.0"], ["0.3.0", "--to", "0.9.0"],
                     ["0.1.0", "--none"], ["x", "--none"], ["0.3.0", "--to", "../x"]]:
            with self.subTest(args):
                self.assertNotEqual(self.run_tool(*args).returncode, 0)
                self.assertFalse(os.path.exists(self.path("releases.json")))


if __name__ == "__main__":
    unittest.main()
