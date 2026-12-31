# What HeedGuard does not detect, and what it keeps

HeedGuard finds known vulnerabilities in the software it can inventory. This page says where that stops, and what stays on your Mac. The [README](../README.md#what-heedguard-is-not) has what it does not try to be.

There are two kinds of gap, and they do not look the same:

- **Not verifiable.** HeedGuard knows that something is there and that it cannot check it. It says so in the app and in `heedguard status`, and it never counts as fine. With nothing else to report, `heedguard status --strict` exits with `5` when there is any.
- **Not seen.** HeedGuard does not read that kind of file or folder, so nothing tells you. The tables below list the ones we know of.

## On your Mac

### Projects

HeedGuard reads lockfiles, because they say which version is installed. It does not run package managers or resolve version ranges.

| Ecosystem | Read | Not seen |
|---|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` | Bun's binary `bun.lockb`; a `package.json` without a lockfile |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, and what `requirements*.txt` pins | A project's own virtual environment. A `requirements*.txt` with a package that has no exact version is counted as *not verifiable*; packages from git, a URL or a local path are not |
| Go | `go.mod` | |
| Rust | `Cargo.lock` | Crates from git or a local path |
| Ruby | `Gemfile.lock`, `gems.locked` | Gems from git or a local path |
| Deno | Nothing: each `deno.lock`, which can hold npm packages, is counted as *not verifiable* | A project without `deno.lock` |
| Java, Kotlin | Nothing: Gradle builds are counted as *not verifiable* | Maven's `pom.xml` |
| PHP, .NET, Swift and others | Nothing | All of it |

With the `yarn.lock` of Yarn 2 and later, packages are matched, but HeedGuard cannot tell direct from transitive or development from production, and offers no command. The same classification is missing for `requirements.txt`. What cannot be classified counts as production, so it is never lowered.

These folders are not walked: `~/Library`, the hidden folders directly in your home, `~/go/pkg`, apps and photo libraries, and any `node_modules`, `.git`, `vendor`, `.venv`, `venv`, `.tox` or `__pycache__`. Symbolic links are not followed. A repo outside your home is read only if you add its folder.

A repo with no activity in 90 days is still checked, but its findings stay folded and do not change the icon.

### Installed software

| What | Limit |
|---|---|
| Apps and Homebrew casks | No vulnerabilities: there is no advisory source that can be matched reliably, so they are *not verifiable*. HeedGuard says which ones are outdated instead, except apps from the App Store and those Homebrew has no cask for |
| Homebrew formulae | Matched with Homebrew's own advisories, which do not cover every formula. One they do not name shows nothing |
| macOS | Security releases of your major version. Background Security Improvements are not covered |
| Global packages | npm with Volta, nvm, Homebrew or a custom `prefix`; pip, pipx, `uv tool`, `cargo install`, gems and Go binaries. Those of pnpm are counted as *not verifiable*. Not seen: global packages of Bun, conda, MacPorts and Nix |
| Gems of Apple's Ruby | *Not verifiable*: only a macOS update can change them |
| Runtimes | Node.js, Python and Go. Ruby, Java, PHP and others are not checked as runtimes |
| Editor extensions | Only the malicious ones and those pulled from the marketplace. Nobody publishes a vulnerability database of extensions, so the rest is *not verifiable* |
| Malware you had and removed | If an advisory calls a version malicious up to 90 days after the last scan that saw it on your Mac, HeedGuard tells you to review your credentials. What was installed and removed between two scans was never seen, and neither was anything before HeedGuard's first scan |
| MCP servers | The package each one runs, when its version is pinned. One without a fixed version is *not verifiable*: it can be another each time |
| Docker images and containers | Not seen |

## On your servers

Packages installed with the system's package manager, read over SSH without root. Containers, programs copied by hand, and the lockfiles of deployed apps are not seen.

| Distribution | Advisories with a fix | CVEs with no fix yet |
|---|---|---|
| Debian, Raspbian | Yes | Yes |
| Ubuntu | Yes. A fix that is only in Ubuntu Pro is reported without a command | Yes |
| Alpine | Yes | Yes, for the releases its security tracker follows |
| AlmaLinux | Yes | Versions 8 and 9, from Red Hat's data |
| Rocky Linux | Yes. Where Rocky published no advisory, AlmaLinux's is used once it is 14 days old | Versions 8 and 9, from Red Hat's data |
| Any other | *Not verifiable* | No |

**A CVE with no fix** is a finding only when it is severe: rated high or critical by the distribution, with a critical CVSS score, or known to be exploited. There are thousands of the rest, and nothing to do about them. `heedguard check CVE-…` answers for any of them.

**Configuration** is read without root too. If only root can read a file, such as `sshd_config` on some distributions, its rules are *not verifiable*. So is the end of support outside Debian and Ubuntu.

**Ports.** A vulnerable package that listens on the network matters more. When a port cannot be tied to a package, HeedGuard lists it as *not verifiable*.

## Everything that shows as not verifiable

| Reason | What it means | What you can do |
|---|---|---|
| `no_source` | There are no advisories to match it with | Nothing: it is a limit of HeedGuard |
| `not_downloaded` | Its advisories are not on this Mac yet | `heedguard update` |
| `not_permitted` | macOS did not let HeedGuard read the folder | Allow it in System Settings › Privacy & Security › Files and Folders, and scan again |
| `missing` | A folder you added is not there, such as one on a disconnected disk | Connect the disk, or remove the folder |
| `cloud_only` | The file is only in iCloud. Reading it would download it | Download it in Finder |
| `unreadable` | The system gave another error | Check the disk or the server |
| `no_lockfile` | Gradle builds without a lockfile, and `requirements*.txt` files with a package that has no exact version: the version in use is not written down | Pin the versions, or use a lockfile |
| `unsupported` | HeedGuard does not read it yet: Gradle lockfiles, `deno.lock` and pnpm's global packages. It is also a setting that could not be checked | Its detail says how many, or why |
| `unpinned` | An MCP server without a fixed version | Pin it |
| `system_ruby` | Gems of Apple's Ruby | Use another Ruby |
| `unknown_editor` | Extensions of an editor based on VS Code that HeedGuard does not know: which registry they come from is not known | Nothing: ask for the editor in an issue |
| `requires_root` | Only root can read it | Check it yourself on the server |
| `not_attributable` | A port that no package could be tied to | Check what listens there |

What a scan cannot read keeps what was last read there: its findings stay open, and new advisories still reach them.

## Limits of the data

- **Only what is published.** A vulnerability with no advisory in the sources is invisible, and so is the time until one is out. Advisories are updated every 2 hours on power and every 6 on battery, and your Mac is scanned once a day.
- **Wrong or missing advisories.** HeedGuard repeats what its sources say. If one lists the wrong versions, the answer is wrong too.
- **What it does not know is there.** Code copied into a repo, a library linked into a program, or a package with a changed name is not recognized.
- **When a version was published is not always known.** HeedGuard says when something you have was published less than 7 days ago, without asking a registry about it, which would tell it what you have. For PyPI, Go and RubyGems it follows the public list of everything published, from the first update on: what came out before that, or during more than 3 days without an update, has no date. For npm and crates.io it uses the dates that npm, pnpm, Yarn 2 or later and Cargo keep on your Mac, so there is no such notice for what only Yarn 1 or Bun downloaded, nor for editor extensions.
- **Install scripts are only looked for in npm packages.** A just-published version that brings one is a warning instead of a note. npm's lockfiles say it since version 2, and pnpm's until version 8. With the others, `yarn.lock`, `bun.lock` and pnpm 9 or later, only an installed copy tells, and Yarn's Plug'n'Play leaves none that is read. When pnpm notes that it did not run the script, it stays a note; npm and Bun may block it too, but do not say so. Crates, gems and Python packages can also run code while they are installed or built, but so many do that it would say nothing: they stay a note.
- **When you last used a tool is known only from your shell history, and only when it has dates.** fish writes them, but macOS's zsh does not unless your `~/.zshrc` has `setopt EXTENDED_HISTORY`. A tool that a script or another app runs is not in it either, so a suggestion to remove something says what is known, and you decide.
- **A match is not proof that you can be attacked.** HeedGuard does not look at whether your code calls the vulnerable part.

Detection is tested against a [corpus](../testdata/corpus/README.md) of packages with known vulnerabilities, and compared with osv.dev and grype. These differences are known, from 2026-12-12:

- **Rocky Linux 9:** 5 CVEs with a fix that grype finds and HeedGuard does not, because neither Rocky nor AlmaLinux published an advisory for them.
- **AlmaLinux 9:** 6 CVEs, for the same reason.
- **Ubuntu 24.04:** 4 CVEs already fixed that no Ubuntu Security Notice named yet.

If you find something HeedGuard should have reported, please open an issue: a missed vulnerability goes into the corpus before it is fixed.

## What it keeps on your Mac

Nothing is uploaded. But these files are a map of the vulnerable software on your Mac and your servers, so it is worth knowing where they are. Only your user can read the first two folders.

| Where | What | In Time Machine |
|---|---|---|
| `~/Library/Application Support/HeedGuard` | Your settings with the names of your servers, the findings with their paths and, for some tools, the day you last ran them, what you muted and why, the packages uninstalled in the last 90 days and the activity log | **Yes** |
| `~/Library/Caches/HeedGuard` | The advisories, and the inventory of the last scan | No |
| `~/Library/Logs/HeedGuard` | Errors of the engine, which early versions wrote, and what Homebrew said the last time you pressed **Update** | No |
| `~/Library/Preferences/dev.heedguard.app.plist` | Window positions, and the IDs of the urgent findings already notified | **Yes** |

macOS leaves caches and logs out of Time Machine by itself. Other backup programs have their own rules: check that yours does not copy the first folder to a place you do not trust.

The activity log keeps 90 days, and 50 MB at most. A mute that ended is kept for 90 days too. Values that look like a secret, such as a token in a URL, are replaced with `[redacted]` before they are written, but only the formats HeedGuard knows.

### Leave it out of Time Machine

```bash
tmutil addexclusion ~/Library/"Application Support"/HeedGuard
```

It needs no password. To check it:

```bash
tmutil isexcluded ~/Library/"Application Support"/HeedGuard
```

It must say `[Excluded]`. The mark is on the folder itself: if you delete the folder and HeedGuard creates it again, run the command again. To undo it, use `tmutil removeexclusion` with the same path.

Backups made before that keep their copy. And without a backup, a new Mac starts with no settings and nothing muted.

### Delete everything

With Homebrew, this uninstalls the app and moves its data to the Trash:

```bash
brew uninstall --zap --cask heedguard
```

Without it, choose **Uninstall HeedGuard…** in the app, and tick the box that deletes its data. Then move the app to the Trash, and delete its preferences:

```bash
defaults delete dev.heedguard.app
```

Nothing is left on your servers: HeedGuard installs nothing there.
