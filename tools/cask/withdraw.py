#!/usr/bin/env python3
"""Withdraws releases in a tap checkout: apps that have one show it as Urgent.

    python3 -I tools/cask/withdraw.py TAP_DIR VERSION... --to SAFE
    python3 -I tools/cask/withdraw.py TAP_DIR VERSION... --none

It adds the versions to releases.json. When the cask installs one of them,
--to brings back the cask of an earlier release from the tap's history, which
`brew upgrade` then installs, and --none disables it until there is another
release. It only writes the two files: review them and open a pull request.
"""
import datetime
import json
import os
import re
import subprocess
import sys

RELEASE = re.compile(r"\d+\.\d+\.\d+(-[a-z]+\.\d+)?")
CASK = "Casks/heedguard.rb"
WHY = "was withdrawn (see github.com/heedguard/heedguard/security/advisories)"


def cask_version(text):
    m = re.search(r'^  version "([^"]+)"$', text, re.M)
    if not m:
        sys.exit(f"{CASK} has no version")
    return m.group(1)


def git(tap, *args):
    return subprocess.run(["git", "-C", tap, *args], check=True, capture_output=True, text=True).stdout


def earlier(tap, version):
    """The last cask of a version in the tap's history."""
    for commit in git(tap, "log", "--format=%H", "--", CASK).split():
        shown = subprocess.run(["git", "-C", tap, "show", f"{commit}:{CASK}"], capture_output=True, text=True)
        if shown.returncode == 0 and "disable!" not in shown.stdout and cask_version(shown.stdout) == version:
            return shown.stdout
    sys.exit(f"the tap never had a cask of {version}")


def disabled(text, today):
    if "disable!" in text:
        return text
    return re.sub(r'^(  homepage "[^"]+"\n)', rf'\1\n  disable! date: "{today}", because: "{WHY}"\n', text, count=1, flags=re.M)


def main(args):
    usage = "usage: tools/cask/withdraw.py TAP_DIR VERSION... (--to SAFE | --none)"
    if args[-1:] == ["--none"]:
        safe, args = None, args[:-1]
    elif args[-2:-1] == ["--to"]:
        safe, args = args[-1], args[:-2]
    else:
        sys.exit(usage)
    if len(args) < 2:
        sys.exit(usage)
    tap, versions = args[0], args[1:]
    for v in versions + ([safe] if safe else []):
        if not RELEASE.fullmatch(v):
            sys.exit(f"{v} is not a release")

    path = os.path.join(tap, "releases.json")
    withdrawn = []
    if os.path.exists(path):
        with open(path) as f:
            withdrawn = json.load(f)["withdrawn"]
    withdrawn += [v for v in dict.fromkeys(versions) if v not in withdrawn]
    if safe in withdrawn:
        sys.exit(f"{safe} is withdrawn")

    with open(os.path.join(tap, CASK)) as f:
        cask = f.read()
    now = datetime.datetime.now(datetime.timezone.utc)
    if safe is None:
        if cask_version(cask) not in withdrawn:
            sys.exit(f"the cask installs {cask_version(cask)}, which is not withdrawn: use --to")
        cask = disabled(cask, now.strftime("%Y-%m-%d"))
        if "disable!" not in cask:
            sys.exit("the cask has no homepage line to put disable! after")
    elif cask_version(cask) != safe or "disable!" in cask:
        cask = earlier(tap, safe)

    doc = {"kind": "heedguard-releases", "schema_version": 1, "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if safe:
        doc["latest"] = safe
    doc["withdrawn"] = withdrawn
    with open(os.path.join(tap, CASK), "w") as f:
        f.write(cask)
    with open(path, "w") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print(f"withdrawn: {', '.join(withdrawn)}; the cask " + (f"installs {safe}" if safe else "is disabled"))


if __name__ == "__main__":
    main(sys.argv[1:])
