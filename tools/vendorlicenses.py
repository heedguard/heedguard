#!/usr/bin/env python3
"""Check the licenses of every module in vendor/ (the repo redistributes them).

Each module listed in vendor/modules.txt must ship at least one license file, and every license
file must be recognised as one of ALLOWED. Anything else fails, so a new license is a decision
made in a PR, not something that slips in with a dependency update.

Usage: tools/vendorlicenses.py [vendor-dir]   (default: vendor)
"""
import os
import re
import sys

ALLOWED = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC"}

# Licenses accepted only in a file that covers a module's documentation, not its
# code (LICENSE.docs). opencontainers/go-digest ships its README and CONTRIBUTING
# under CC BY-SA 4.0, which allows redistributing them unchanged next to the
# license; its code is Apache-2.0.
DOCS_ALLOWED = {"CC-BY-SA-4.0"}
DOCS_FILE = re.compile(r"^LICEN[CS]E[._-]docs?$", re.IGNORECASE)

LICENSE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)([._-].*)?$", re.IGNORECASE)


def _norm(text):
    return " ".join(text.split()).lower()


def classify(text):
    """Return an SPDX-like identifier for a license text, or None if unknown."""
    t = _norm(text)
    if "gnu affero general public license" in t:
        return "AGPL"
    if "gnu lesser general public license" in t or "gnu library general public license" in t:
        return "LGPL"
    if "gnu general public license" in t:
        return "GPL"
    if "attribution-sharealike 4.0 international" in t:
        return "CC-BY-SA-4.0"
    if "mozilla public license" in t:
        return "MPL-2.0"
    if "apache license" in t and "version 2.0" in t:
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in t:
        return "MIT"
    if "permission to use, copy, modify, and/or distribute this software for any purpose" in t or (
        "permission to use, copy, modify, and distribute this software for any purpose" in t
    ):
        return "ISC"
    if "redistribution and use in source and binary forms" in t:
        if "neither the name" in t or "names of its contributors" in t:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    return None


def modules(vendor):
    """Module paths listed in vendor/modules.txt (the replacement path when replaced)."""
    out = []
    with open(os.path.join(vendor, "modules.txt"), encoding="utf-8") as f:
        for line in f:
            if not line.startswith("# "):
                continue
            parts = line[2:].split()
            if "=>" in parts:
                target = parts[parts.index("=>") + 1]
                # A local directory replacement is not vendored code from a third party.
                if target.startswith((".", "/")):
                    continue
                out.append(target)
            else:
                out.append(parts[0])
    return out


def check(vendor):
    """Return a list of problems; empty means every vendored module is allowed."""
    problems = []
    for mod in modules(vendor):
        d = os.path.join(vendor, *mod.split("/"))
        if not os.path.isdir(d):
            continue  # listed but no package used from it: nothing redistributed
        files = sorted(n for n in os.listdir(d) if LICENSE_FILE.match(n) and os.path.isfile(os.path.join(d, n)))
        if not files:
            problems.append(f"{mod}: no license file")
            continue
        for name in files:
            with open(os.path.join(d, name), encoding="utf-8", errors="replace") as f:
                kind = classify(f.read())
            if kind in DOCS_ALLOWED and DOCS_FILE.match(name):
                continue
            if kind not in ALLOWED:
                problems.append(f"{mod}/{name}: {kind or 'unrecognised license'} is not allowed")
    return problems


def main(argv):
    vendor = argv[1] if len(argv) > 1 else "vendor"
    problems = check(vendor)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        print(f"allowed: {', '.join(sorted(ALLOWED))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
