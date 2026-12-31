<div align="center">

<img src="docs/brand/logo.svg" alt="HeedGuard" width="300">

### Few alerts. All worth heeding.

A read-only security watcher for developers on macOS.<br>
It knows what is installed on your Mac and your servers, and tells you only about what affects you, with the command to fix it.

[![macOS 13+](https://img.shields.io/badge/macOS-13%2B-1F5F7A?style=flat-square)](#install)
[![Universal binary](https://img.shields.io/badge/Apple%20silicon%20%2B%20Intel-universal-1F5F7A?style=flat-square)](#install)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-1F5F7A?style=flat-square)](LICENSE)
[![No telemetry](https://img.shields.io/badge/telemetry-none-1F5F7A?style=flat-square)](#privacy)

[Install](#install) · [Quick start](#quick-start) · [What it checks](#what-it-checks) · [How it works](#how-it-works) · [Privacy](#privacy) · [Verify a release](#verify-a-release) · [FAQ](#faq)

<img alt="The HeedGuard panel in the macOS menu bar: a one-line verdict, then each finding grouped by where it is installed, with the command that fixes it and a Copy button." src="docs/images/panel-light.png" width="406">

</div>

## Why HeedGuard

Working with AI agents, you collect software you don't remember installing: global packages, dependencies of dozens of repos, MCP servers, editor extensions, language runtimes. Add a Linux server or two. When a vulnerability is published, there is no quick way to know whether it affects you.

The pieces to answer that exist (scanners, advisory databases, auditors), but they are scattered, you have to remember to run them, and they answer with three hundred lines. HeedGuard runs them for you, all the time, and keeps the list short.

- **Only what affects you, with the exact fix.** One finding per advisory and package, grouped by where it lives: "this repo: one command fixes 12", not twelve rows.
- **It reads, never writes.** HeedGuard proposes; you run the command. Your inventory never leaves your Mac.
- **Silence you can audit.** No alerts should not require faith. Everything it checked and ruled out is in **Activity**, and anything it could not check says *not verifiable*. It never counts as fine.

## Highlights

- **One list for everything you run:** your Mac, the lockfiles of every repo in your home folder, global packages, runtimes, editor extensions, AI agent configuration and your Linux servers over SSH.
- **Zero setup.** It finds your repos by itself: no project to register, no config file to write.
- **Deterministic.** Code and data decide what is installed and which advisory applies. No LLM is ever involved in detection.
- **Commands from templates, not guesses.** A command is offered only where one run of your package manager fixes the finding, or fails visibly without changing anything. Otherwise HeedGuard says what has to happen and why, such as *"depends on X, which pins the vulnerable version"*.
- **Fixes are verified.** A finding is marked resolved only after a later scan sees the fixed version.
- **Quiet by design.** A system notification only for urgent findings (actively exploited, critical in something exposed to the network, or a malicious package), once each. No badge counts, no scores, no streaks.
- **Small and local.** No root, no Full Disk Access, no daemon of its own, no telemetry. Advisories are downloaded and matched on your Mac.
- **Verifiable builds.** Signed and notarized, and reproducible: rebuild a release and compare it byte for byte.

## Install

> [!NOTE]
> HeedGuard is in beta: it works, and it still changes often. If it is noisy or misses something, please [open an issue](https://github.com/heedguard/heedguard/issues).

You need [Homebrew](https://brew.sh) and macOS 13 Ventura or later, on Apple silicon or Intel. If you do not have Homebrew, install it first. Then, in Terminal:

```bash
brew install --cask heedguard/tap/heedguard
```

This installs **HeedGuard.app** and links the `heedguard` command-line tool into your `PATH`.

On first launch, HeedGuard shows what it will read and asks before it starts.

> [!IMPORTANT]
> **Allow every folder macOS asks about: Desktop, Documents and Downloads.** HeedGuard can only warn you about what it can read. If you deny one, a vulnerable or malicious package in the repos you keep there goes undetected, and all you will see is that folder marked as *not verifiable*.
>
> HeedGuard only reads: it never changes your files, and [your inventory stays on your Mac](#privacy). macOS asks once per folder. If you denied one, turn it on in **System Settings › Privacy & Security › Files & Folders › HeedGuard**.

## Quick start

The app lives in the menu bar. Its icon changes shape, not only color, with what needs attention, and the panel opens with a one-line verdict:

| Icon | Meaning |
|---|---|
| Empty brackets `[ ]` | Nothing pending. The panel says when it last checked, and how much |
| A dot inside `[•]` | Warnings, to look at when you have time |
| A solid block with `!` | Urgent: an actively exploited vulnerability, a critical one in something exposed to the network, or a malicious package |
| A slash `[/]` | The data is out of date or the engine is not running, and nothing urgent is known |

Everything in the app is also in the terminal:

```console
$ heedguard status
Urgent: 1 urgent · 3 warnings · 12 informational
  · 2 not verifiable · 41 resolved in 30 days
Last scan 2026-12-18 09:12 · advisories 2026-12-18 08:04 · 48213 packages

repo ~/code/shop
  fix: cd -- '/Users/you/code/shop' && npm install 'left-pad-utils@2.4.1'
  URGENT  F-7Q2M4K  left-pad-utils 2.4.0  CVE-2026-10432

server web-01 (deploy@web-01.example.com)
  run it on web-01: sudo apt-get update && sudo apt-get install \
      --only-upgrade 'openssl'
  WARNING F-K9JF3C  openssl 3.0.15-1~deb12u1  CVE-2026-20871
```

<sub>Illustrative output: the identifiers and versions are examples.</sub>

```bash
heedguard check CVE-2024-3094          # does this advisory affect me? Offline
heedguard check npm/lodash@4.17.20     # ...or this package?
heedguard mute F-K9JF3C --until 2027-01-31 --reason "patched in the next deploy"
heedguard log                          # what every run checked, one line each
heedguard status --json                # the same, for scripts
```

`status` and `check` exit with `0` when there is nothing to do, `1` for warnings, `2` for urgent findings, `3` on error, `4` when the data is out of date, and `5` with `--strict` when something could not be verified. That makes them usable in scripts and git hooks.

## What it checks

**Known vulnerabilities** in:

| Where | What |
|---|---|
| macOS | macOS and Safari versions, and Homebrew formulae. Apps and casks only when they are outdated: no source of their vulnerabilities can be matched reliably |
| Your repos | Lockfiles anywhere in your home folder: npm, pnpm, Yarn v1 and Bun; Poetry, uv, PDM, Pipenv and `requirements.txt`; Go modules; Cargo; Bundler |
| Global tools | npm globals, pip, pipx and `uv tool`, `cargo install`, gems, Go binaries |
| Runtimes | Node.js, Python and Go versions installed with Volta, nvm, fnm, pyenv, asdf, mise or uv, including the ones past end of life |
| Editors | VS Code, Cursor, Windsurf, VSCodium, Kiro, Antigravity and Positron: extensions with advisories or pulled from the marketplace |
| Linux servers | System packages of Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux, read over SSH |

Each finding is classified as direct or transitive and as production or development, so a vulnerable test dependency doesn't shout like a production one.

**Configuration** that weakens you:

- **AI agents:** Claude Code permission modes and hooks; MCP servers in Claude Code, Claude Desktop, VS Code, Cursor, Codex and Gemini CLI that run unpinned packages or talk to plain `http://`; third-party plugins and marketplaces that update themselves.
- **Your Mac:** FileVault, firewall, Gatekeeper, SIP, automatic updates, a supported macOS version, sharing services that are turned on.
- **Your servers:** password or root login over SSH, unattended upgrades, firewall, databases listening on public addresses, pending reboots, a supported release.

Advisories come from [OSV](https://osv.dev) (npm, PyPI, Go, crates.io, RubyGems and malicious packages), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [Homebrew](https://formulae.brew.sh), the [Node.js security WG](https://github.com/nodejs/security-wg), the [PSF](https://github.com/psf/advisory-database), [SOFA](https://sofa.macadmins.io) for macOS and Safari, and each server distribution's own security data. The CVE Program's [full list](https://github.com/CVEProject/cvelistV5) is kept too, so you can look up any CVE: when HeedGuard cannot check whether it affects you, it says so and shows what the CVE is about.

## How it works

```mermaid
flowchart LR
    A[Inventory<br/>Mac, repos, servers] --> C{Match<br/>on your Mac}
    B[(Advisory databases<br/>downloaded and kept locally)] --> C
    C --> D[Findings<br/>with level and fix command]
    D --> E[Menu bar app]
    D --> F[CLI and JSON]
    C --> G[Activity log<br/>what was checked and ruled out]
```

- **Two parts.** A small engine written in Go (static binary, no CGO) does all the work. The SwiftUI app only displays its files and runs its commands. Both ship inside the same signed bundle.
- **Scheduled by launchd.** Every 4 minutes, a LaunchAgent asks the engine whether an advisory update or a scan is due, and whether a lockfile or a global package changed. Most of the time the answer is no, and it exits. Only what changed is read again.
- **Incremental advisories.** After the first download, updates fetch only what changed.
- **Agentless servers.** HeedGuard uses your `~/.ssh/config` and the system `ssh`. On the server it runs one fixed, read-only script from its own catalogue, through `/bin/sh`. It installs nothing, needs no root, and never runs anything a server sends back.
- **Untrusted input everywhere.** Package names, versions, paths, advisories and server output are validated before they are used, and a value that does not fit is rejected and logged, never executed. Fix commands are built from templates, with every value quoted.

## Privacy

Your inventory stays on your Mac. The engine only downloads public data, and never sends what you have installed:

| Host | What for |
|---|---|
| `osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev` | OSV advisories. The API is asked for CPython's advisory list only, with no versions |
| `pypi.org`, `index.golang.org`, `rubygems.org` | The public list of everything newly published, to say when something you have is only a few days old. Only for the ecosystems you use, and Go's (about 15 MB a day) only on power; turn it off with `heedguard config set checks.recent_days 0` |
| `www.cisa.gov` | Known Exploited Vulnerabilities catalog |
| `formulae.brew.sh` | Homebrew advisories and cask versions |
| `github.com`, `release-assets.githubusercontent.com` | The [CVE list](https://github.com/CVEProject/cvelistV5), so that looking up any CVE needs no connection. About 700 MB the first time, only on power; turn it off with `heedguard config set checks.all_cves false` |
| `codeload.github.com`, `raw.githubusercontent.com` | Node.js advisories; Node.js release schedule; VS Code marketplace removals; HeedGuard's own releases, to tell you about a new or a withdrawn one, without saying which you have. Turn that off with `heedguard config set checks.own_version false` |
| `peps.python.org`, `go.dev` | Python and Go release cycles |
| `sofafeed.macadmins.io` | macOS and Safari security releases |
| `security-metadata.canonical.com` | Ubuntu security notices, and CVEs with no fix yet |
| `security.access.redhat.com` | CVEs with no fix yet, for Rocky Linux and AlmaLinux |
| `security.alpinelinux.org` | CVEs with no fix yet, for Alpine |

When something with a finding looks like it could be removed, HeedGuard also looks in your shell history for when you last ran it, so that it does not suggest removing what you use. It keeps only the name of the tool and the day, never the commands or their arguments. It tells you before reading it for the first time; turn it off in Settings or with `heedguard config set checks.shell_history false`.

The servers you add are contacted over SSH only, with your keys and your agent.

The findings and the activity log stay in your user folder, and Time Machine copies them. [docs/limits.md](docs/limits.md#what-it-keeps-on-your-mac) says where they are, how to leave them out of your backups and how to delete everything.

**Claude is optional.** HeedGuard sends nothing to Claude. **Copy prompt for Claude**, in the menu of a finding, copies a message with the finding and the proposed fix, for you to read and paste in Claude or any other assistant. Without Claude, HeedGuard works the same.

## Security of HeedGuard itself

A security tool that asks for trust should need as little of it as possible.

- **Read-only:** it never changes your system or your servers. The one thing it can change is itself: **Update**, on the card of a new version, runs `brew upgrade` for HeedGuard and nothing else, and only when you press it.
- **Least privilege:** no root, no Full Disk Access, no entitlements; hardened runtime.
- **Few dependencies:** the engine vendors its Go modules and uses no CGO. The app uses no third-party Swift packages.
- **Signed and notarized** with a Developer ID. Muting an urgent finding from the terminal waits for confirmation in the signed app, so a script or an agent cannot silence it on its own.
- **Signed provenance:** releases are built in the open by GitHub Actions, which has no access to the signing key, and signed on the maintainer's Mac only if a build made there is the same. Anyone can check that the two match.
- **Reproducible builds:** the same commit and the same Xcode give the same bytes, from any folder.

Found a vulnerability? Please report it privately, as described in [SECURITY.md](SECURITY.md).

### Verify a release

[docs/verify-release.md](docs/verify-release.md) shows how to check who signed your copy, that it is the app GitHub Actions built from the public source code, and how to build it yourself and compare.

## What HeedGuard is not

Being honest about the limits is part of the deal:

- **Not an antivirus or EDR.** It does not watch processes or detect intrusions in progress.
- **It does not block or fix anything.** It reads, and proposes a command; you decide.
- **It finds known vulnerabilities only.** Zero-days are, by definition, not in any database.
- **It does not look for leaked secrets** in `.env` files, agent configuration or shell history.
- **Not for Windows**, and not a GUI for Linux. Linux servers are scanned from your Mac.
- **Not a dashboard for teams.** It is built for one person and a short list.

[docs/limits.md](docs/limits.md) has the details: what is not covered in each ecosystem and distribution, and why something shows as *not verifiable*.

## Roadmap

- [x] Vulnerabilities across the Mac, repos, global tools, runtimes and editors
- [x] AI agent and macOS posture checks
- [x] Linux servers over SSH: packages and posture
- [x] Menu bar app in English and Spanish, with activity log, mute and verified fixes
- [x] Supply chain watch: catch a known malicious or just-published package minutes after it is installed
- [ ] Optional triage with Claude: better ordering and plain-language explanations
- [ ] Deeper servers: Docker images and containers, deployed lockfiles, the engine as a Linux CLI

## FAQ

<details>
<summary><b>How is this different from osv-scanner, Trivy or <code>brew vulns</code>?</b></summary>

They are excellent at scanning a project or an image when you run them, and HeedGuard relies on the same data. What HeedGuard adds is continuity and context: it watches everything on your Mac and your servers without being asked, merges duplicates, separates what you ship from what you only test with, and tells you what is worth your time, with the command. Unlike `brew vulns`, it never sends your inventory to an API.
</details>

<details>
<summary><b>Does it slow my Mac down?</b></summary>

It shouldn't. Advisories are updated every 2 hours on power and every 6 on battery, and your Mac is scanned once a day. In between, every 4 minutes on power and every 15 on battery, it compares the change dates of folders and lockfiles, which takes under a second of CPU, and reads only what changed. When that brings a new package, its ecosystem's advisories are updated too, at most every 15 minutes. In low power mode it doesn't, and you can turn it off in Settings or with `heedguard config set schedule.watch false`.
</details>

<details>
<summary><b>Why doesn't it fix things for me?</b></summary>

Because a tool that can write to your system and your servers is a much bigger target, and an upgrade is a decision only you can take with your project in mind. HeedGuard gives you the exact command, and verifies the result on the next scan.
</details>

<details>
<summary><b>Can it ignore the vulnerable lockfiles I keep for tests?</b></summary>

Lockfiles in a repo's `testdata`, `fixtures` or `__fixtures__` folders are still listed, but do not move the icon. Malicious packages and actively exploited vulnerabilities do, unless you mark the folder yourself:

```bash
heedguard config add-test-data ~/code/shop/testdata
```

It asks for confirmation in the terminal. `remove-test-data` undoes it. What is really installed there, next to a `node_modules` or a `.venv`, always counts.
</details>

<details>
<summary><b>Do I need Claude or an account anywhere?</b></summary>

No. It works on your Mac, with public advisory data it has already downloaded. Claude is an optional button.
</details>

<details>
<summary><b>How do you pronounce it?</b></summary>

*Heed* as in "pay heed": the guard you actually listen to, because it only speaks when something affects you.
</details>

## Build from source

Requires Go and Xcode 27 or later.

```bash
go build -trimpath -o heedguard ./cmd/heedguard   # the engine and CLI
swift build --package-path app -c release        # the app
tools/validate.sh                                # every test and check
```

`tools/bundle.sh --version 0.2.0 --unsigned` assembles `HeedGuard.app` the way releases are built. The files the engine writes, and the JSON it prints, are documented in [docs/file-formats.md](docs/file-formats.md).

## Contributing

Issues and pull requests are welcome. Before a large change, please open an issue so we can agree on the approach. Two rules are not negotiable: detection stays deterministic, and HeedGuard stays read-only. `tools/validate.sh` must pass, and commits are signed off (`git commit -s`). [CONTRIBUTING.md](CONTRIBUTING.md) has the details.

## Acknowledgements

HeedGuard stands on the work of [OSV](https://osv.dev) and [OSV-SCALIBR](https://github.com/google/osv-scalibr), [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the [CVE Program](https://www.cve.org) (CVE is a trademark of The MITRE Corporation; its list is used under the [CVE terms of use](https://www.cve.org/Legal/TermsOfUse)), [Homebrew](https://brew.sh), the [Node.js security WG](https://github.com/nodejs/security-wg), the [Python Software Foundation](https://github.com/psf/advisory-database), [Mac Admins' SOFA](https://sofa.macadmins.io), and the security teams of Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux.

## License

[Apache-2.0](LICENSE) © The HeedGuard Authors

The license covers the code, not the name or the icon: a fork needs its own. [TRADEMARKS.md](TRADEMARKS.md) says what you can do without asking.
