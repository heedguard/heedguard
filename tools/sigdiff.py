#!/usr/bin/env python3
"""Checks that a signed Mach-O, or app bundle, is the unsigned one it was
made from.

    python3 -I tools/sigdiff.py SIGNED UNSIGNED

The maintainer signs what CI built; this shows they did. tools/bundle.sh also
uses it before signing, to compare CI's build with the maintainer's own. Both
files lose their signature with Apple's codesign --remove-signature (the Go
linker leaves an ad-hoc one on arm64), and then must be byte for byte the
same but for one field per slice: the vmsize of __LINKEDIT, which codesign
rounds to whole pages to fit the signature it adds, and does not shrink when
it removes it. That field maps the linker's tables, not code. Any other
byte that differs, a slice more or less, or a length that differs fails.

Given two folders, such as HeedGuard.app signed and stapled and the same app
unsigned, they must hold the same files and links: Mach-O files compare as
above and the rest byte for byte. Only the signed one may have what signing
and stapling add, Contents/_CodeSignature and Contents/CodeResources.

Exits 0 when they match, 1 when they do not, 2 on bad input. macOS only.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

SIGNING_ONLY = ("Contents/_CodeSignature", "Contents/CodeResources")
FAT_MAGIC = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def slices(b):
    """Yields (offset, size) of each slice of a fat or thin Mach-O."""
    if len(b) >= 8 and struct.unpack(">I", b[:4])[0] == FAT_MAGIC:
        n = struct.unpack(">I", b[4:8])[0]
        if n > 16:
            raise ValueError("too many slices")
        for i in range(n):
            _, _, off, size, _ = struct.unpack(">5I", b[8 + 20 * i:28 + 20 * i])
            if off + size > len(b):
                raise ValueError("slice out of the file")
            yield off, size
    else:
        yield 0, len(b)


def linkedit_vmsize(b, base):
    """The file offset of __LINKEDIT's vmsize in the slice at base."""
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack("<8I", b[base:base + 32])
    if magic != MH_MAGIC_64:
        raise ValueError("not a 64-bit Mach-O slice")
    p, end = base + 32, base + 32 + sizeofcmds
    for _ in range(ncmds):
        cmd, size = struct.unpack("<2I", b[p:p + 8])
        if size < 8 or p + size > end:
            raise ValueError("bad load command")
        if cmd == LC_SEGMENT_64 and b[p + 8:p + 24].rstrip(b"\0") == b"__LINKEDIT":
            return p + 32  # segname[16], then vmaddr, then vmsize
        p += size
    raise ValueError("no __LINKEDIT")


def unsigned(path, tmp):
    out = os.path.join(tmp, str(len(os.listdir(tmp))))
    shutil.copyfile(path, out)
    r = subprocess.run(["codesign", "--remove-signature", out], capture_output=True, text=True)
    if r.returncode != 0 and "not signed" not in r.stderr:
        raise ValueError("codesign: " + r.stderr.strip())
    with open(out, "rb") as f:
        return f.read()


def macho(path):
    with open(path, "rb") as f:
        head = f.read(4)
    return len(head) == 4 and (struct.unpack(">I", head)[0] == FAT_MAGIC or struct.unpack("<I", head)[0] == MH_MAGIC_64)


def same_macho(signed, plain, tmp):
    """None when they match, else what differs. Raises ValueError on bad input."""
    a, b = unsigned(signed, tmp), unsigned(plain, tmp)
    sa, sb = list(slices(a)), list(slices(b))
    if len(a) != len(b) or sa != sb:
        return "different layout: sizes or slices differ"
    masked = set()
    try:
        for off, _ in sa:
            for f in (linkedit_vmsize(a, off), linkedit_vmsize(b, off)):
                masked.update(range(f, f + 8))
    except struct.error as e:
        raise ValueError(str(e))
    diff = [i for i in range(len(a)) if a[i] != b[i] and i not in masked]
    if diff:
        return f"{len(diff)} bytes differ, the first at offset {diff[0]}"
    return None


def tree(root):
    """Relative path → "dir", "file", "link:<target>" or "other" under root."""
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            full = os.path.join(d, n)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                out[rel] = "link:" + os.readlink(full)
            elif os.path.isdir(full):
                out[rel] = "dir"
            elif os.path.isfile(full):
                out[rel] = "file"
            else:
                out[rel] = "other"
    return out


def signing_only(rel):
    return any(rel == s or rel.startswith(s + "/") for s in SIGNING_ONLY)


def same_tree(signed, plain, tmp):
    ts, tp = tree(signed), tree(plain)
    extra = sorted(r for r in ts if r not in tp and not signing_only(r))
    missing = sorted(set(tp) - set(ts))
    if extra or missing:
        return f"different files: {extra[:3]} only signed, {missing[:3]} only unsigned"
    for rel, kind in sorted(tp.items()):
        if ts[rel] != kind:
            return f"{rel}: {ts[rel]} and {kind}"
        if kind != "file":
            continue
        a, b = os.path.join(signed, rel), os.path.join(plain, rel)
        if macho(a) or macho(b):
            if why := same_macho(a, b, tmp):
                return f"{rel}: {why}"
            continue
        with open(a, "rb") as fa, open(b, "rb") as fb:
            if fa.read() != fb.read():
                return f"{rel}: differs"
    return None


def main():
    if len(sys.argv) != 3:
        print("usage: python3 -I tools/sigdiff.py SIGNED UNSIGNED", file=sys.stderr)
        return 2
    signed, plain = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        try:
            if os.path.isdir(signed) and os.path.isdir(plain):
                why = same_tree(signed, plain, tmp)
            elif os.path.isfile(signed) and os.path.isfile(plain):
                why = same_macho(signed, plain, tmp)
            else:
                raise ValueError("give two files or two folders")
        except (OSError, ValueError) as e:
            print("error:", e, file=sys.stderr)
            return 2
    if why:
        print(why)
        return 1
    print("same: only the signature differs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
