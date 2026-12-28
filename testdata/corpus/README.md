# Detection corpus

Known vulnerable packages in every lockfile format the engine reads. `internal/corpus` runs the whole engine over this folder: walk, inventory, dependency scope, the advisory cache built by the real updater, and the match. The test fails on any missing detection. It runs in `go test ./...`, so `tools/validate.sh` runs it, on macOS and on Linux.

| Path | What it covers |
|---|---|
| `npm/lock` | package-lock v3: a direct dependency, a transitive one, a development prerelease |
| `npm/boundary` | versions equal to a `fixed` event, the prerelease that fixes a prerelease range, a withdrawn record |
| `npm/pnpm`, `npm/yarn`, `npm/bun` | the other npm lockfiles; two versions of one package in one `yarn.lock`; in `bun`, a hijacked release that is malicious by GitHub's mark, without a `MAL-` record |
| `npm/malicious` | a `MAL-` record, transitive, and the hijacked release that brings it in |
| `npm/malicious-script`, `npm/malicious-plain` | the same malicious package installed, with and without an install script: `node_modules` holds only its `package.json`, whose script is `true`. In `npm/malicious` it is not installed, so the engine says that only the lockfile names it |
| `npm/script-*` | a made-up package per npm lockfile format that brings an install script: marked by the lockfile (`npm`, `pnpm8`), or in the installed copy (`pnpm`, `yarn`, `bun`). In `none` it has no script, and in `blocked` pnpm noted that it did not run it. Published a day ago, the first ones are a Warning |
| `pypi/*` | `requirements.txt`, poetry, uv, Pipfile.lock and an installed `site-packages`; PEP 503 names and PEP 440 prereleases |
| `go/go.mod` | pseudo-versions, `+incompatible`, `last_affected`, a range with no fix |
| `cargo/` | `Cargo.lock` with its manifest: a direct crate, a transitive one, a dev-dependency, two versions of one crate on both sides of a reopened range, and a crate from git that is not inventoried; `cargo/boundary` has fixed versions, one from the sparse index |
| `bundler/` | `Gemfile.lock` with its `Gemfile`: a direct gem, a transitive one with a platform suffix, a development group and a gem from a local path that is not inventoried; `bundler/boundary` has a four-segment fixed version |
| `globals/` | Global tools: a pipx environment and a uv tool one, each with its package and a dependency, `cargo install` from `.crates2.json` (a crate from git is not inventoried), and a Ruby's gems, where a default gem shadowed by a newer copy does not count |
| `runtimes/` | Runtimes, as a home folder: Node.js 22.10.0 and 22.23.4 with nvm, CPython 3.12.4 and 3.12.14 with pyenv, Go 1.22.0 with golang.org/dl (checked as `stdlib` and `toolchain`). The folders are empty but for a `.keep`: the version is the folder's name. Editor extensions: VS Code's in `.vscode/extensions` (its `extensions.json`, with one entry in `.obsolete` and one without a folder), and one of Cursor's with only its `package.json`. MCP servers: `.claude.json` runs axios 1.14.1 (malicious) with npx, requests 2.19.1 with uvx, one server `@latest` (not verifiable) and one local script. Release calendars: `advisories/eol-{node,python,go}.json`, snapshots of 2026-12-12; Go 1.22 is the one line without support |
| `system/`, `apps/` | macOS 26.7.1 (a `SystemVersion.plist`) and Safari 26.6 (an `Info.plist`), both behind on purpose |
| `homebrew/` | Cellar receipts: `git` matched against Homebrew's own advisories, `openssl@3` with none |
| `servers/` | Servers: the package databases of five container images pinned by digest (`image` in each folder), as HeedGuard's reads over SSH return them: `os-release` and `dpkg` (Debian 12, Ubuntu 24.04), `apk` (Alpine 3.18) or `rpm` (Rocky Linux 9, AlmaLinux 9). The images are the oldest of their release, so they carry known vulnerable packages with fixes. `capture.sh` captures them again with docker. The test reads them with the parsers and the grouping of `heedguard scan` (`scan.Input.CollectServers`), so Debian and Alpine are matched by source package and the others by binary one. In `expected.json` and `golden.txt` their file is `<server>:<path on the server>` |

Files:

- `expected.json`: hand-written cases, each with the advisories that must and must not be found and why, and `malicious` where being malware or not is the point. Any alias of an advisory counts.
- `golden.txt`: everything the engine finds over the corpus, one line per advisory and location, checked against the oracle. A line that disappears is a false negative. A new line fails too, until it has been checked and the file regenerated.
- `advisories/Node.json`: three entries of the Node.js security working group's `vuln/core/index.json` (MIT), in that file's own shape. `advisories/CPython.json`: three `PSF-*` records of OSV's GIT ecosystem as OSV serves them, without `details`. osv.dev cannot be asked about either by version, so the oracle does not cover them: each case in `expected.json` says why, from the entry's expressions or the record's tags.
- `advisories/macOS.json` and `advisories/Safari.json`: SOFA's v2 feeds (Apache-2.0, sofafeed.macadmins.io) of 2026-12-12, cut to macOS 27, 26 and 15 and to Safari 27 and 26, with the fields the engine reads. osv.dev does not carry them, so the oracle does not cover them; each case in `expected.json` says why.
- `advisories/VSCode.json`: eight `MAL-` records of OSV's `VSCode` ecosystem, as OSV serves them on 2026-12-12, three of them for Open VSX. `advisories/RemovedPackages.md`: the head of `microsoft/vsmarketplace`'s list (MIT) with its first 30 rows. The oracle leaves both as they are: osv.dev's query does not mix Open VSX's records in, and does not carry the list.
- `advisories/Homebrew.json`: the `git` records of `https://formulae.brew.sh/api/advisories.json`, in that file's own shape (CC0). osv.dev has no Homebrew ecosystem, so the oracle does not cover it; the detections were checked by a separate script.
- `advisories/servers/`: the servers' advisories. `Debian.json`, `Alpine.json`, `Rocky_Linux.json` and `AlmaLinux.json` are every osv.dev record that names a server's package in its release, with only that release's entries and the fields the engine keeps, as OSV redistributes them from each distribution. `com.ubuntu.noble.usn.oval.xml` is Canonical's OVAL of Ubuntu Security Notices for noble (CC BY-SA 4.0), cut to the notices that test an installed package and everything they reference, each element as Canonical wrote it; the `.bz2` next to it is what the updater is served, and the test checks that both agree.
- `advisories/<ecosystem>.json`: every osv.dev record that names a corpus package, kept so the test needs no network. Only the fields the engine keeps (no summaries or details). The records come from [OSV](https://osv.dev) and the databases it aggregates (GitHub Advisory Database, PyPA Advisory Database, Go Vulnerability Database, RustSec Advisory Database), published under CC-BY 4.0 (RustSec under CC0).

## The oracle

`TestOracle` compares the engine with matchers that share none of its code:

- osv.dev's API, which matches on the server;
- grype, from another family with another database, when it is installed (`brew install grype`).

osv-scanner is not used: it shares osv-scalibr's version comparison with the engine. A version osv.dev says is affected and the engine misses fails the test. Every other difference is printed for someone to investigate. Only the corpus's synthetic package names and versions are sent, never a real inventory. It runs every week on GitHub (`.github/workflows/detection.yml`), with the advisories of the day: against the snapshot, everything published since would look like a miss.

```bash
HEEDGUARD_ORACLE=1 go test ./internal/corpus -run TestOracle -v
```

To refresh the advisory snapshot from osv.dev, then regenerate `golden.txt` and review the diff:

```bash
HEEDGUARD_ORACLE=1 HEEDGUARD_ORACLE_UPDATE=1 go test ./internal/corpus -run TestOracle -v
go test ./internal/corpus -run TestCorpus -update
```

Known differences with grype 0.122.1 (2026-12-11, Cargo and Bundler cases added 2026-12-12). The two agree advisory by advisory except for:

- `@babel/traverse` 8.0.0-alpha.2, `GHSA-67hx-6x53-jw92`: grype has the range `>=8.0.0-alpha.0,<8.0.0-alpha.4` but does not apply it to a prerelease. osv.dev agrees with the engine.
- `flatmap-stream` 0.1.1, `MAL-2025-20690`: grype's database has no OSV `MAL-` records. Both find the two GHSA records of the same incident.

- `rexml` 3.2.4 and `time` 0.1.43: grype matches them; the engine does not inventory them on purpose, since they come from a local path and from git, not from rubygems.org or crates.io.

grype keeps the platform in a gem's version (`1.13.3-x86_64-darwin`); the comparison cuts it, as the engine does.

### Servers

`TestOracle` also checks the servers:

- osv.dev, for every package version of Debian, Alpine, Rocky Linux and AlmaLinux: a record it says affects the version and that has a fix in the release must be found, or the test fails. A record without a fix in the release is only counted: it is a finding when it is severe. osv.dev does not carry Ubuntu's notices (USNs): grype covers Ubuntu.
- grype, over the same images by digest (`--platform linux/amd64`), with its own database. Only its matches with a fix are compared, by CVE; the differences are printed.

`HEEDGUARD_ORACLE_UPDATE=1` rewrites `advisories/servers/` too: osv.dev's records and Canonical's current OVAL, cut again (it needs `bzip2`).

Results on 2026-12-12, osv.dev and grype 0.122.1: osv.dev, 300 package versions and no false negative (103 records without a fix in the release). Debian 12 and Alpine 3.18 agree with grype CVE by CVE. The differences:

- **Rocky Linux 9: Rocky lacks errata, AlmaLinux fills them.** Rocky never published part of its errata (OSV, Apollo and its repos' `updateinfo` all lack them), so the engine reads AlmaLinux 9's for Rocky 9 packages, where Rocky has no advisory with the same CVEs. Without it grype found 106 CVEs with a fix that the engine missed, glibc's CVE-2023-4911 (Looney Tunables) among them. With it, 5 remain (on 8 packages), the same gaps AlmaLinux has (libssh's CVE-2023-48795, expat's CVE-2013-0340, ncurses's CVE-2022-29458, ca-certificates's CVE-2023-37920 and openssl's CVE-2024-13176), and grype has every CVE the engine finds. The 153 detections osv.dev does not report for Rocky Linux 9 are those AlmaLinux advisories (ALSA-…). `AlmaLinux.json` therefore also holds the records that name a Rocky server's packages.
- AlmaLinux 9: 6 CVEs (glibc's CVE-2025-8058, util-linux's CVE-2026-53613 and CVE-2026-13595, ncurses's CVE-2022-29458, openssl's CVE-2024-13176, ca-certificates's CVE-2023-37920) have a fix in grype's data and no AlmaLinux erratum in OSV.
- Ubuntu 24.04: 4 CVEs (perl's CVE-2026-8376, CVE-2026-42496 and CVE-2026-42497, ncurses's CVE-2025-69720, systemd's CVE-2026-40225) are fixed in Ubuntu's CVE tracker, which grype reads, but no USN names them yet, so Canonical's OVAL does not carry them.

A reported false negative is added here before it is fixed.
