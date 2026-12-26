#!/usr/bin/env python3
"""Runs HeedGuard over its own repo.

It builds the engine, clones the commit checked out into an empty home folder
and scans it with today's Go advisories. It fails when a dependency of the repo
has an advisory with a fix, or is malware; an advisory without a fix is only
printed. The exit code of "heedguard status" is no use here: a first scan takes
everything it finds as already known.

For Linux: on a Mac the scan would also read the Mac's own software.
Usage: python3 -I tools/selfscan.py
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def judge(doc, repo):
    """The findings on the repo's own files that must be fixed, those without a
    fix, and what makes the scan worth nothing."""
    fix, wait, broken = [], [], []
    seen_test_data = False
    for f in doc["findings"]:
        if f["state"] != "open" or not f.get("package"):
            continue
        for loc in f["locations"]:
            path = loc.get("path", "")
            if not path.startswith(repo + os.sep):
                continue
            if loc.get("test_data"):
                seen_test_data = seen_test_data or f.get("ecosystem") == "Go"
                continue
            ids = ", ".join(f.get("aliases") or [f["id"]])
            line = f"{os.path.relpath(path, repo)}: {f['package']} {loc.get('version', '')}: {ids}"
            if f.get("kind") == "malicious":
                fix.append(line + ": malware")
            elif loc.get("fixed"):
                fix.append(f"{line}: fixed in {loc['fixed']}")
            else:
                wait.append(line)
    for n in doc.get("not_verifiable") or []:
        if n["check"] == "advisories:Go":
            broken.append(f"the Go advisories could not be read: {n['reason']}")
    if not seen_test_data:
        broken.append("the old Go modules in the test data were not found: the scan proves nothing")
    return fix, wait, broken


def main():
    if sys.platform != "linux":
        sys.exit("run it on Linux: on a Mac the scan would also read the Mac's own software")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = os.path.realpath(tmp)
        engine = os.path.join(tmp, "heedguard-engine")
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-o", engine, "./cmd/heedguard"],
                       cwd=ROOT, check=True, env={**os.environ, "CGO_ENABLED": "0"})
        home = os.path.join(tmp, "home")
        repo = os.path.join(home, "heedguard")
        os.mkdir(home)
        subprocess.run(["git", "clone", "--quiet", ROOT, repo], check=True)
        env = {"HOME": home, "PATH": os.environ["PATH"]}
        subprocess.run([engine, "update", "--ecosystems", "Go"], check=True, env=env, cwd=home)
        subprocess.run([engine, "scan", "--quiet"], check=True, env=env, cwd=home)
        # Its exit code says what needs doing: 3 and above are errors.
        out = subprocess.run([engine, "status", "--json"], env=env, cwd=home, stdout=subprocess.PIPE)
        fix, wait, broken = judge(json.loads(out.stdout), repo)
    for line in wait:
        print("no fix yet:", line)
    for line in broken + fix:
        print(line, file=sys.stderr)
    if broken or fix:
        sys.exit(1)
    print("OK: no dependency of this repo has an advisory with a fix")


if __name__ == "__main__":
    main()
