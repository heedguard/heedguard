# Security policy

HeedGuard reads a whole Mac and connects to servers, so a flaw in it matters. Thank you for looking.

## Report a vulnerability

Please report it privately, never in a public issue: open the repository's **Security** tab and choose **[Report a vulnerability](https://github.com/heedguard/heedguard/security/advisories/new)**. Only the maintainers can read it.

Include what you can: the version (`heedguard version`), what an attacker needs and gets, and the steps or a file that reproduce it. Do not attach your real inventory: `findings.json` and the activity log list the vulnerable software of your machines.

What to expect:

- an answer within 7 days;
- an assessment within 14 days, with whether it is accepted and the plan;
- a fix and a public advisory as soon as it is ready, within 90 days, with credit to you unless you prefer otherwise.

HeedGuard has a single maintainer today. If an answer is late, please ask again in the same report.

## Supported versions

Only the latest release gets security fixes.

## What counts

- Running code, or writing outside HeedGuard's own files, because of something it reads: a lockfile, a package name, a path, an advisory or a server's answer.
- A fix command that does something other than what HeedGuard says it does.
- Data about your machines leaving your Mac, except to Claude when you ask for it.
- Hiding a finding: an advisory copy, a repository or a server that makes HeedGuard say you are fine when you are not.
- A published app that does not match its source code.

A vulnerable package that HeedGuard does not detect is a bug, and very welcome as a public issue.

**A known limit:** another program running as your own user can edit HeedGuard's files, mute a finding or unload its background task. macOS file permissions do not protect against that. HeedGuard makes such changes visible, but does not prevent them.

## If a release is withdrawn

A release that must not be used is removed from the downloads, and announced in this repository's [security advisories](https://github.com/heedguard/heedguard/security/advisories). HeedGuard shows it as an urgent finding if it is the one you have, unless you turned off the check for new versions.

This replaces it with the latest safe release, also when that one is older:

```bash
brew update && brew upgrade --cask heedguard
```

If the advisory says that no release is safe yet, uninstall it:

```bash
brew uninstall --cask heedguard
```

Do not rely on the finding alone: a compromised release could hide it. The advisory is what counts.

## Official sources

- The repository: `github.com/heedguard/heedguard`
- The Homebrew tap: `heedguard/tap` (`github.com/heedguard/homebrew-tap`)
- The site: `heedguard.com`

Anything else is not HeedGuard, whatever [its name or icon](TRADEMARKS.md) say. It is never distributed through npm or pip, nor with `curl | sh`. The app is signed by the Apple team `9DRW3GY233`:

```bash
codesign -dv /Applications/HeedGuard.app 2>&1 | grep TeamIdentifier
```

[Verify a release](docs/verify-release.md) explains how to check that an app matches its source code.
