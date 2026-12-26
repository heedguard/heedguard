import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("selfscan", os.path.join(HERE, "..", "selfscan.py"))
selfscan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selfscan)

REPO = "/home/x/heedguard"


def finding(path="go.mod", fixed="1.1.0", test_data=False, state="open", kind="advisory"):
    loc = {"path": f"{REPO}/{path}", "version": "1.0.0", "fixed": fixed, "test_data": test_data}
    return {"id": "F-1", "kind": kind, "ecosystem": "Go", "package": "example.com/m",
            "aliases": ["GO-1"], "state": state, "locations": [loc]}


KNOWN = finding("testdata/go.mod", test_data=True)


class SelfScan(unittest.TestCase):
    def judge(self, *findings, not_verifiable=()):
        return selfscan.judge({"findings": list(findings), "not_verifiable": list(not_verifiable)}, REPO)

    def test_only_test_data_passes(self):
        self.assertEqual(self.judge(KNOWN), ([], [], []))

    def test_an_advisory_with_a_fix_fails(self):
        fix, wait, broken = self.judge(KNOWN, finding())
        self.assertEqual(fix, ["go.mod: example.com/m 1.0.0: GO-1: fixed in 1.1.0"])
        self.assertEqual((wait, broken), ([], []))

    def test_an_advisory_without_a_fix_is_only_printed(self):
        fix, wait, _ = self.judge(KNOWN, finding(fixed=""))
        self.assertEqual((fix, len(wait)), ([], 1))

    def test_malware_fails_without_a_fix(self):
        fix, _, _ = self.judge(KNOWN, finding(fixed="", kind="malicious"))
        self.assertEqual(len(fix), 1)

    def test_closed_findings_and_other_folders_do_not_count(self):
        other = finding()
        other["locations"][0]["path"] = "/home/x/other/go.mod"
        self.assertEqual(self.judge(KNOWN, finding(state="fixed"), other), ([], [], []))

    def test_a_scan_that_finds_nothing_or_has_no_advisories_fails(self):
        self.assertEqual(len(self.judge()[2]), 1)
        nv = {"check": "advisories:Go", "reason": "not_downloaded"}
        self.assertEqual(len(self.judge(KNOWN, not_verifiable=[nv])[2]), 1)


if __name__ == "__main__":
    unittest.main()
