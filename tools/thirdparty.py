#!/usr/bin/env python3
"""Write the licenses of the third-party code linked into the engine.

The modules come from the binaries themselves (`go version -m`), so the file lists what ships,
not everything in vendor/. Every LICENSE, COPYING, NOTICE and PATENTS of a module is included,
also those of its subfolders, plus Go's own license: its runtime and standard library are in the
binary too. A module without a license file is an error.

Usage: tools/thirdparty.py OUTPUT BINARY...
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vendorlicenses as vl  # noqa: E402

NOTICE_FILE = re.compile(r"^(NOTICE|PATENTS)([._-].*)?$", re.IGNORECASE)
RULE = "=" * 78


def linked(text):
    """{module: version} of the `dep` lines in the output of `go version -m`."""
    deps = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[1] == "dep":
            deps[parts[2]] = parts[3]
    return deps


def texts(vendor, module, others=()):
    """[(path inside the module, text)]; a module nested in this one is left to itself."""
    root = os.path.join(vendor, *module.split("/"))
    nested = {os.path.join(vendor, *m.split("/")) for m in others if m.startswith(module + "/")}
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if os.path.join(d, x) not in nested)
        for name in sorted(files):
            if vl.DOCS_FILE.match(name) or name.endswith(".go"):
                continue  # the documentation is not in the binary
            if vl.LICENSE_FILE.match(name) or NOTICE_FILE.match(name):
                path = os.path.join(d, name)
                with open(path, encoding="utf-8", errors="replace") as f:
                    out.append((os.path.relpath(path, root), f.read().strip()))
    return out


def render(vendor, deps, go_version, go_license):
    """The whole file. Raises ValueError when a module has no license file at its root."""
    parts = [
        "HeedGuard includes the third-party software listed below, under these licenses.",
        f"{RULE}\nGo {go_version} (runtime and standard library)\n{RULE}\n\n{go_license.strip()}",
    ]
    for module in sorted(deps):
        found = texts(vendor, module, deps)
        if not any(vl.LICENSE_FILE.match(path) for path, _ in found):
            raise ValueError(f"{module}: no license file")
        body = "\n\n".join(f"--- {path} ---\n\n{text}" for path, text in found)
        parts.append(f"{RULE}\n{module} {deps[module]}\n{RULE}\n\n{body}")
    return "\n\n\n".join(parts) + "\n"


def go_license():
    """Go's LICENSE: in GOROOT, or one level up in Homebrew's formula."""
    root = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True, check=True).stdout.strip()
    for path in (os.path.join(root, "LICENSE"), os.path.join(os.path.dirname(root), "LICENSE")):
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                return f.read()
    raise ValueError(f"Go's LICENSE not found in {root}")


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    deps, version = {}, ""
    for binary in argv[2:]:
        text = subprocess.run(["go", "version", "-m", binary], capture_output=True, text=True, check=True).stdout
        version = text.splitlines()[0].split(": go")[-1]
        deps.update(linked(text))
    try:
        if not deps:
            raise ValueError("the binaries list no modules")
        out = render("vendor", deps, version, go_license())
    except ValueError as e:
        print(e, file=sys.stderr)
        return 1
    with open(argv[1], "w", encoding="utf-8") as f:
        f.write(out)
    print(f"licenses of Go and {len(deps)} modules in {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
