# Verify a release

You can check two things without trusting us: who signed your copy, and that it was built from the source code you can read.

## Who signed it

```bash
codesign --verify --strict --deep /Applications/HeedGuard.app && codesign -dv /Applications/HeedGuard.app 2>&1 | grep TeamIdentifier
spctl -a -vv /Applications/HeedGuard.app
```

The team is `9DRW3GY233`, and `spctl` answers `source=Notarized Developer ID`.

## That it matches the source code

The app and the engine build reproducibly: the same commit and the same Xcode give the same bytes, from any folder. Build the release's tag without a signature and compare:

```bash
git clone https://github.com/heedguard/heedguard && cd heedguard
git checkout v0.2.0                      # the version you installed
tools/bundle.sh --version 0.2.0 --unsigned
python3 -I tools/sigdiff.py /Applications/HeedGuard.app out/bundle/HeedGuard.app
```

You need the Go version of `go.mod` (Go downloads it by itself) and the Xcode the release was built with, which its notes name: another Xcode gives another app binary. Clone the whole history, not a shallow copy: the build number counts the commits.

`sigdiff` strips the signatures with Apple's `codesign --remove-signature` and requires the same files, byte for byte. There is one exception, a field in each architecture of each executable: the `vmsize` of `__LINKEDIT`, which `codesign` rounds up to fit the signature and does not shrink when it is removed. Only the signed app may contain `Contents/_CodeSignature` and the stapled notarization ticket.

If they do not match, please [tell us in private](../SECURITY.md).
