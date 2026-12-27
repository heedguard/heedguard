#!/usr/bin/env python3
"""Checks that what people install is what GitHub Actions built from the tag.

    python3 -I tools/verifyrelease.py                    # what the tap installs
    python3 -I tools/verifyrelease.py --release 0.2.0    # a published release
    python3 -I tools/verifyrelease.py --release 0.2.0 --from DIR

The first one starts where Homebrew does, at the cask of the tap. The second
one is for a release that the tap does not have yet, and the third for files
that are not published yet: DIR holds the two zips and their .sha256.

It checks that:
- the cask is one that tools/cask/write.sh makes, but for its version and
  checksum, and releases.json names the same version;
- the signed zip has the expected checksum and holds only HeedGuard.app;
- the unsigned zip has a provenance from the release workflow, for the commit of
  the tag, and that commit is on main;
- Apple notarized the app, signed by our team, and it carries its ticket;
- the app is the unsigned one but for the signature (tools/sigdiff.py).

Exits 0 when all of it holds, or when nothing is published; 1 when something
does not; 2 when it could not check because the network or GitHub did not answer.
macOS only, in a clone with the whole history. Needs gh, signed in.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "heedguard/heedguard"
TAP = "https://github.com/heedguard/homebrew-tap"
TEAM = "9DRW3GY233"
TEMPLATE = "tools/cask/heedguard.rb.in"
URL = "https://github.com/heedguard/heedguard/releases/download/v#{version}/HeedGuard-#{version}.zip"
VERSION = re.compile(r"\d+\.\d+\.\d+(-[a-z]+\.\d+)?")
# Developer ID, issued by Apple to our team.
REQUIREMENT = ("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
               " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
               f' and certificate leaf[subject.OU] = "{TEAM}" and identifier "dev.heedguard.app"')


class Mismatch(Exception):
    """What is published is not what it should be."""


class Unreachable(Exception):
    """The check could not be made."""


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def last_line(r):
    lines = (r.stderr.strip() or r.stdout.strip()).splitlines()
    return lines[-1] if lines else f"exit code {r.returncode}"


def git(*args):
    r = run("git", "-C", ROOT, *args)
    if r.returncode != 0:
        raise Mismatch(f"git {args[0]}: {last_line(r)}")
    return r.stdout


# The tap.

def judge_tap(cask, releases, templates):
    """The version and checksum that the tap installs, or None when it installs
    nothing. cask and releases are the text of the files, None when missing."""
    if cask is None:
        if releases is not None:
            raise Mismatch("the tap has releases.json but no cask")
        return None
    version = re.search(r'^  version "([^"\n]*)"$', cask, re.M)
    sha = re.search(r'^  sha256 "([0-9a-f]{64})"$', cask, re.M)
    if not version or not VERSION.fullmatch(version[1]) or not sha:
        raise Mismatch("the cask has no valid version and sha256")
    version, sha = version[1], sha[1]

    if releases is None:
        raise Mismatch("the tap has a cask but no releases.json")
    try:
        doc = json.loads(releases)
        latest, withdrawn = doc.get("latest"), doc["withdrawn"]
        if not isinstance(withdrawn, list):
            raise ValueError("withdrawn is not a list")
    except (ValueError, KeyError, AttributeError) as e:
        raise Mismatch(f"releases.json is not valid: {e}")

    # A withdrawn release with no safe one before it: Homebrew refuses the cask.
    plain, disabled = re.subn(r'^\n  disable! date: "\d{4}-\d\d-\d\d", because: "[^"\n#\\]*"\n', "", cask, flags=re.M)
    made = [t.replace("@VERSION@", version).replace("@SHA256@", sha).replace("@URL@", URL) for t in templates]
    if plain not in made:
        raise Mismatch("the cask is not one that tools/cask/write.sh makes")
    if disabled:
        if version not in withdrawn or latest is not None:
            raise Mismatch(f"the cask is disabled but releases.json does not have {version} as withdrawn, with no latest")
        return None
    if version in withdrawn:
        raise Mismatch(f"the cask installs {version}, which is withdrawn")
    if latest != version:
        raise Mismatch(f"the cask installs {version} and releases.json says {latest}")
    return version, sha


def read_tap(tmp):
    tap = os.path.join(tmp, "tap")
    r = run("git", "clone", "-q", "--depth", "1", TAP, tap)
    if r.returncode != 0:
        raise Unreachable(f"the tap: {last_line(r)}")

    def text(name):
        path = os.path.join(tap, name)
        if os.path.islink(path):
            raise Mismatch(f"{name} is a link")
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8", errors="replace", newline="") as f:
            return f.read()

    # The template changes with time: the cask can be of any commit of main.
    templates = [git("show", f"{c}:{TEMPLATE}")
                 for c in git("log", "--format=%H", "--diff-filter=AM", "origin/main", "--", TEMPLATE).split()]
    return judge_tap(text("Casks/heedguard.rb"), text("releases.json"), templates)


# The files.

def download(version, name, folder):
    """Without credentials, like Homebrew."""
    path = os.path.join(folder, name)
    url = f"https://github.com/{REPO}/releases/download/v{version}/{name}"
    r = run("curl", "--silent", "--show-error", "--location", "--proto", "=https", "--retry", "4", "--retry-all-errors",
            "--max-time", "300", "--max-filesize", "200M", "--write-out", "%{http_code}", "--output", path, url)
    if r.stdout in ("404", "410"):
        raise Mismatch(f"{name} is not in the release v{version}")
    if r.returncode != 0 or r.stdout != "200":
        raise Unreachable(f"{name}: HTTP {r.stdout} {r.stderr.strip()}")


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_sum(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        m = re.fullmatch(r"([0-9a-f]{64})  \S+\n?", f.read(200))
    if not m:
        raise Mismatch(f"{os.path.basename(path)} is not a checksum")
    return m[1]


def check_sum(path, want):
    if (got := sha256(path)) != want:
        raise Mismatch(f"{os.path.basename(path)} is {got}, not {want}")


def extract(path, folder):
    os.mkdir(folder)
    r = run("ditto", "-x", "-k", path, folder)
    if r.returncode != 0:
        raise Mismatch(f"{os.path.basename(path)} does not open: {last_line(r)}")
    app = os.path.join(folder, "HeedGuard.app")
    if os.listdir(folder) != ["HeedGuard.app"] or os.path.islink(app):
        raise Mismatch(f"{os.path.basename(path)} holds something other than HeedGuard.app")
    return app


# The app.

def check_provenance(path, version):
    commit = git("rev-parse", f"refs/tags/v{version}^{{commit}}").strip()
    if run("git", "-C", ROOT, "merge-base", "--is-ancestor", commit, "origin/main").returncode != 0:
        raise Mismatch(f"the tag v{version} is not on main")
    for wait in (5, 20, None):
        r = run("gh", "attestation", "verify", path, "--repo", REPO,
                "--signer-workflow", f"{REPO}/.github/workflows/release.yml",
                "--source-ref", f"refs/tags/v{version}", "--source-digest", commit, "--deny-self-hosted-runners")
        if r.returncode == 0:
            return
        if wait:
            time.sleep(wait)
    if run("gh", "api", f"repos/{REPO}", "--silent").returncode != 0:
        raise Unreachable("GitHub does not answer gh")
    raise Mismatch(f"no valid provenance: {last_line(r)}")


def check_signature(app):
    r = run("codesign", "--verify", "--strict", "--deep", f"-R={REQUIREMENT}", app)
    if r.returncode != 0:
        raise Mismatch(f"not signed by our Developer ID: {last_line(r)}")


def check_notarized(app):
    r = run("xcrun", "stapler", "validate", app)
    if r.returncode != 0:
        raise Mismatch("stapler finds no valid notarization ticket")
    # Asks Apple too: a ticket can be revoked after it was stapled.
    r = run("codesign", "--verify", "--strict", "--check-notarization", "-R=notarized", app)
    if r.returncode != 0:
        raise Mismatch(f"not notarized: {last_line(r)}")


def check_same(signed, unsigned):
    r = run(sys.executable, "-I", os.path.join(ROOT, "tools/sigdiff.py"), signed, unsigned)
    if r.returncode != 0:
        raise Mismatch(f"the app is not the one built from the tag: {last_line(r)}")


def verify(version, want, folder, tmp, say):
    """Runs every check that can be made, so that a failure tells how much of
    the release is wrong. want is the cask's checksum, None without a cask."""
    ok, unreachable = True, None

    def check(what, f, *args):
        nonlocal ok, unreachable
        try:
            result = f(*args)
        except Mismatch as e:
            ok = False
            say(f"FAIL  {what}: {e}")
            return None
        except Unreachable as e:
            unreachable = e
            say(f"?     {what}: {e}")
            return None
        say(f"ok    {what}")
        return result or True

    signed = os.path.join(folder, f"HeedGuard-{version}.zip")
    unsigned = os.path.join(folder, f"HeedGuard-{version}-unsigned.zip")
    if want:
        check("checksum of the cask", check_sum, signed, want)
    for zipped in (signed, unsigned):
        check(f"published checksum of {os.path.basename(zipped)}", lambda: check_sum(zipped, read_sum(zipped + ".sha256")))
    check("provenance", check_provenance, unsigned, version)
    app = check("signed zip opens", extract, signed, os.path.join(tmp, "signed"))
    plain = check("unsigned zip opens", extract, unsigned, os.path.join(tmp, "unsigned"))
    if app:
        check("signature", check_signature, app)
        check("notarization", check_notarized, app)
    if app and plain:
        check("same app as the one built from the tag", check_same, app, plain)
    if ok and unreachable:  # a check that failed counts more than one not made
        raise unreachable
    return ok


def main(argv):
    p = argparse.ArgumentParser(description="Checks a published release. See the top of the file.")
    p.add_argument("--release", metavar="VERSION")
    p.add_argument("--from", dest="folder", metavar="DIR")
    args = p.parse_args(argv)
    version, want = args.release and args.release.removeprefix("v"), None
    if version and not VERSION.fullmatch(version):
        p.error("VERSION is X.Y.Z or X.Y.Z-beta.N")
    if args.folder and not version:
        p.error("--from needs --release")

    def say(line):
        # What the files say goes to a log that GitHub reads for commands.
        print("".join(c if c.isprintable() else "?" for c in line).replace("::", ": :"), flush=True)

    with tempfile.TemporaryDirectory() as tmp:
        try:
            if not version:
                installs = read_tap(tmp)
                if not installs:
                    say("The tap installs nothing: there is nothing to check.")
                    return 0
                version, want = installs
            say(f"HeedGuard {version}, " + (args.folder or ("from the tap" if want else "from its release")))
            folder = args.folder
            if not folder:
                folder = os.path.join(tmp, "release")
                os.mkdir(folder)
                for name in (f"HeedGuard-{version}.zip", f"HeedGuard-{version}-unsigned.zip"):
                    download(version, name, folder)
                    download(version, name + ".sha256", folder)
            if not verify(version, want, folder, tmp, say):
                say("FAIL: this is not what it should be")
                return 1
        except Mismatch as e:
            say(f"FAIL: {e}")
            return 1
        except (Unreachable, OSError) as e:
            say(f"Not checked: {e}")
            return 2
    say("OK: it is what GitHub Actions built from the tag, signed by us and notarized by Apple")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
