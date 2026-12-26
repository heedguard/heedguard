# Contributing

Issues and pull requests are welcome. Before a large change, please open an issue so we can agree on the approach. A vulnerability in HeedGuard is reported [privately](SECURITY.md), never in an issue.

**Do not paste your inventory** in issues or pull requests: `findings.json`, the activity log and the full output of `heedguard status` list the vulnerable software of your machines.

## Two rules that are not negotiable

- **Detection is deterministic.** Code and data decide what is installed and which advisory applies. No LLM takes part.
- **HeedGuard only reads.** It never changes the system or a server. It proposes a command, built from a template with every value validated and quoted, and the user runs it.

And everything that comes from outside is untrusted: advisories, lockfiles, package names, paths and server output.

## If you use HeedGuard on the same Mac

`testdata/corpus` has lockfiles that name vulnerable and malicious packages, to test the detection. Nothing in them is installed, but HeedGuard finds your clone and reports the malicious ones as urgent. From the root of the clone, tell it they are test data:

```bash
heedguard config add-test-data "$PWD/testdata/corpus"
```

It asks you to type the folder's name, and applies from the next scan.

## Validate your change

You need a Mac with Xcode 27 or later, Go, [Hugo](https://gohugo.io) for the website, and `govulncheck`:

```bash
brew install hugo
go install golang.org/x/vuln/cmd/govulncheck@latest
```

This runs every test and check, and must pass:

```bash
tools/validate.sh
```

A fix or a new behavior comes with its test. Code, comments and documentation are in English; the app's text is in English and Spanish, in `Localizable.xcstrings`.

## Sign off your commits

There is no contributor license agreement. Instead, each commit carries a `Signed-off-by` line with the author's name and email, which states that you may contribute it under this project's [license](LICENSE), as the [Developer Certificate of Origin](https://developercertificate.org) says. `-s` adds it:

```bash
git commit -s
```

To check your branch, and to add the line to the commits that lack it:

```bash
tools/dco.sh origin/main..HEAD
```

```bash
git rebase --signoff origin/main
```

The email becomes public. GitHub's `noreply` address works.

Commits must also be [signed with a key](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits), which is a different thing: it proves who made them.

## Dependencies

The fewer, the better: each one is code that runs on the Macs of people who trust this one. The app takes no third-party Swift packages. For a new Go module, the pull request says:

- what it is for, and why the standard library or a few lines of our own are not enough;
- which modules it brings with it, and how much the binary grows;
- who maintains it, and its license, which `tools/vendorlicenses.py` must allow;
- that it builds without CGO.

Run `go mod tidy` and `go mod vendor`, and commit `vendor/` in the same pull request.

New versions wait 7 days after they are published, unless they fix a vulnerability. Dependabot opens those pull requests, and a person reviews and merges them.
