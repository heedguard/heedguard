# Verify a release

You can check who signed your copy, and that it was built from the source code you can read. The examples use version 0.2.0: put yours, which `heedguard version` prints.

## Who signed it

```bash
codesign --verify --strict --deep /Applications/HeedGuard.app && codesign -dv /Applications/HeedGuard.app 2>&1 | grep TeamIdentifier
spctl -a -vv /Applications/HeedGuard.app
```

The team is `9DRW3GY233`, and `spctl` answers `source=Notarized Developer ID`.

## That it matches the source code

GitHub Actions builds each release from its tag, in [a workflow](../.github/workflows/release.yml) that has no access to the signing key, and attaches the unsigned app to the release with a signed statement of the commit and the workflow it comes from ([SLSA provenance](https://slsa.dev)). The maintainer builds the tag on their Mac too, and signs GitHub's app only if both are the same.

From a clone of this repository, with the [GitHub CLI](https://cli.github.com), download the unsigned app and check its provenance:

```bash
gh release download v0.2.0 -R heedguard/heedguard -p '*-unsigned.zip' && gh attestation verify HeedGuard-0.2.0-unsigned.zip -R heedguard/heedguard --signer-workflow heedguard/heedguard/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

Then check that the app you installed is that one, but for the signature:

```bash
ditto -x -k HeedGuard-0.2.0-unsigned.zip unsigned && python3 -I tools/sigdiff.py /Applications/HeedGuard.app unsigned/HeedGuard.app
```

It answers `same: only the signature differs`.

`sigdiff` strips the signatures with Apple's `codesign --remove-signature` and requires the same files, byte for byte. There is one exception, a field in each architecture of each executable: the `vmsize` of `__LINKEDIT`, which `codesign` rounds up to fit the signature and does not shrink when it is removed. Only the signed app may contain `Contents/_CodeSignature` and the stapled notarization ticket.

If they do not match, please [tell us in private](../SECURITY.md).

## Checked every day

[A workflow](../.github/workflows/verify.yml) makes these checks when a release is published, and every day on the one the Homebrew tap installs. It also checks that the cask is the one this repository makes. [Its runs](https://github.com/heedguard/heedguard/actions/workflows/verify.yml) are public, and a failure opens an issue. To make the same checks on your Mac, from a clone with the whole history:

```bash
python3 -I tools/verifyrelease.py
```

## Build it yourself

This does not need to trust GitHub either. The app and the engine build reproducibly: the same commit and the same Xcode give the same bytes, from any folder and wherever Xcode is installed. Build the release's tag without a signature and compare:

```bash
git clone https://github.com/heedguard/heedguard && cd heedguard
git checkout v0.2.0                      # the version you installed
tools/bundle.sh --version 0.2.0 --unsigned
python3 -I tools/sigdiff.py /Applications/HeedGuard.app out/bundle/HeedGuard.app
```

You need the Go version of `go.mod` (Go downloads it by itself) and the Xcode the release was built with, which its notes name: another Xcode gives another app binary. Clone the whole history, not a shallow copy: the build number counts the commits.
