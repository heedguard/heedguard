import os
import subprocess
import tempfile
import unittest

DCO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dco.sh")
ANA = ("Ana", "ana@example.com")
BOT = ("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com")


class Dco(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        # A git hook that runs these tests sets GIT_DIR and the like.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        self.git("init", "-q", "-b", "main")
        self.commit("base")
        self.git("tag", "base")

    def git(self, *args, who=ANA):
        subprocess.run(["git", "-c", f"user.name={who[0]}", "-c", f"user.email={who[1]}", *args],
                       cwd=self.dir, env=self.env, check=True, capture_output=True)

    def commit(self, message, who=ANA):
        self.git("commit", "-q", "--allow-empty", "-m", message, who=who)

    def dco(self, *args):
        return subprocess.run([DCO, *(args or ["base..HEAD"])], cwd=self.dir, env=self.env,
                              capture_output=True, text=True)

    def test_signed(self):
        self.commit("a\n\nSigned-off-by: Ana <ana@example.com>")
        self.commit("b\n\nSigned-off-by: Bo <bo@example.com>\nSigned-off-by: Ana <Ana@Example.com>")
        self.commit("bump\n\nSigned-off-by: dependabot[bot] <support@github.com>", who=BOT)
        r = self.dco()
        self.assertEqual((r.returncode, r.stdout), (0, "OK: 3 commits signed off\n"), r.stderr)

    def test_not_signed(self):
        for message in ["a", "a\n\nSigned-off-by: Bo <bo@example.com>",
                        "a\n\nSigned-off-by: Ana <support@github.com>",
                        "a\n\nSigned-off-by: Ana <ana@example.com>\n\nMore text, so that is no trailer."]:
            with self.subTest(message):
                self.git("reset", "-q", "--hard", "base")
                self.commit(message)
                self.assertEqual(self.dco().returncode, 1)

    def test_one_bad_commit_among_good_ones(self):
        self.commit("bad")
        self.commit("good\n\nSigned-off-by: Ana <ana@example.com>")
        r = self.dco()
        self.assertEqual(r.returncode, 1)
        self.assertIn("1 of 2 commits", r.stderr)

    def test_merges_are_skipped(self):
        self.git("switch", "-q", "-c", "side")
        self.commit("a\n\nSigned-off-by: Ana <ana@example.com>")
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "side")
        self.assertEqual(self.dco().returncode, 0)

    def test_bad_range(self):
        for args in [["nothing..HEAD"], ["--all"], [""], ["base", "HEAD"]]:
            with self.subTest(args):
                self.assertNotIn(self.dco(*args).returncode, (0, 1))


if __name__ == "__main__":
    unittest.main()
