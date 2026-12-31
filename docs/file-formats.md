# File formats

The files the engine writes and the documents it prints with `--json`. This page fixes their shapes. Every document here has an example in [`testdata/contract/`](../testdata/contract/), which both the Go tests (`internal/contract`) and the Swift tests (`HeedGuardKit`) read: a change that breaks one side breaks both.

| File | Where | Written by | Read by | Regenerable |
|---|---|---|---|---|
| `config.json` | Application Support | `heedguard config` | engine, app | no |
| `findings.json` | Application Support | `scan`, `update` | app, `status` | yes, with a scan |
| `decisions.json` | Application Support | `mute`, and the engine when a decision expires or reopens | engine, app | no |
| `state.json` | Application Support | engine only | engine; the app reads one field | partly |
| `activity/YYYY-MM-DD.jsonl` | Application Support | engine | `log`, app | no |
| `history.jsonl.gz` | Application Support | `scan` | engine | no |
| `progress/<pid>.json` | Application Support | `scan`, `update`, `run` while they run | app | yes, it lives as long as the run |
| SSH hosts document | stdout of `heedguard config ssh-hosts --json` | engine | app | yes |
| inventory document | stdout of `heedguard inventory --json` | engine | engine on the Mac, over SSH | yes |

Application Support is `~/Library/Application Support/HeedGuard/`; on Linux, `$XDG_STATE_HOME/heedguard/` for state and `$XDG_CONFIG_HOME/heedguard/` for `config.json`. The advisory store in `~/Library/Caches/HeedGuard/` is internal to the engine, not part of this contract: it carries its own format version and is rebuilt from scratch when that version changes. Its layout is described in `internal/advisories`.

## Common rules

**Header.** Every JSON document, and every line of the activity log, starts with:

```json
{ "kind": "findings", "schema_version": 1 }
```

`kind` names the document, so a reader never takes one file for another. `schema_version` is one integer per kind, starting at 1.

**When the version changes.** Adding an optional field does not change it: readers ignore fields they do not know. Removing or renaming a field, changing its type or meaning, or adding a value to an enum that a reader must act on (a new `level`, a new finding `state`) bumps it.

**Readers.**
- The app accepts a range of versions per kind and refuses anything else with a clear message ("This version of HeedGuard can't read findings written by a newer engine. Update HeedGuard."), never guessing.
- The engine migrates older files when it starts, under the lock: it keeps the old file once as `<name>.v<N>.bak` and writes the new one atomically. It refuses a newer version it does not know and exits with code 3, touching nothing.
- The engine on the Mac reads inventories from servers whose CLI may be older, so it supports every inventory version since 1.
- Size limits before parsing: `findings.json` 64 MiB, inventory documents 64 MiB, the other files 4 MiB, a log line 64 KiB. Anything larger is an error, not a partial read.

**Values.**
- UTF-8 JSON. Keys in English, `snake_case`.
- Times are RFC 3339 in UTC with `Z`. Dates without time (`until`) are `YYYY-MM-DD` and mean the end of that day in the user's time zone.
- Paths are absolute, as found. `~` never appears in a file; only the human-readable output shortens paths.
- Absent and `null` mean the same; writers omit empty optional fields.
- Anything that came from outside (package names, versions, paths, advisory IDs, server output) was validated before it reached a file. Readers still treat it as plain text: never as markup, a link or a command, except `command.text`, which only the user copies.

**Permissions.** The Application Support folder is `0700` and every file `0600`, owned by the user. The engine checks this on every start: if a file is looser or owned by someone else, it tightens what it can, logs it as an `error` entry and, for `decisions.json`, flags it as changed outside the engine (below).

**Atomic writes and the lock.**
- One lock, `lock` in the Application Support folder, taken with `flock(LOCK_EX)` by every process that writes: a scheduled scan, "Scan now" and the CLI. A writer that cannot take it within 30 s gives up with code 3 and says another run is in progress.
- Each JSON file is written whole: to `.<name>.tmp` in the same folder, `fsync`, `rename` over the old one, then `fsync` of the folder. A cut at any point leaves either the old file or the new one. A writer that died leaves at most a temporary file, which the next one deletes after taking the lock.
- The activity log is appended under the same lock, one `write` per line, then `fsync`. A reader skips a last line without its newline: it is a write that was cut.
- Readers do not take the lock; `rename` gives them a consistent file.

**Changes outside the engine**. After each write of `decisions.json`, the engine stores its SHA-256 in `state.json` (`decisions_sha256`). If the file on disk no longer matches, the engine logs it and the app shows that decisions changed outside HeedGuard. It is a signal, not a protection: a process running as the user can change both files.

## Shared values

| Name | Values |
|---|---|
| `level` | `urgent`, `warning`, `info` |
| finding `state` | `open`, `muted`, `accepted`, `resolved`, `withdrawn` |
| `machine` | `local` for this Mac; otherwise the server as the user wrote it in `config.json`: an alias of `~/.ssh/config` or `[user@]server[:port]` |
| `relation` | `direct`, `transitive`, `unknown` |
| `scope` | `production`, `development`, `unknown` |
| `fix_kind` | `direct` (change one dependency), `regenerate` (the fixed version fits every declared range: regenerating the lockfile is enough), `range` (a declared range must change), `none` (no fix published), `unknown` |
| finding ID | `F-` and 10 characters of Crockford base32 (`F-7KQ2M9X4BD`), minted once and stored (`internal/identity`). The CLI accepts any unique prefix of at least 4 characters after `F-` |

## `findings.json`

What the last scan and the last advisory update found. It is the only contract between the engine and the app, and `heedguard status --json` prints it unchanged but for `stale`. It can be thrown away: a scan writes it again, and the decisions and identities that must survive live in `decisions.json` and `state.json`.

| Field | Meaning |
|---|---|
| `engine_version` | Version of the engine that wrote it |
| `generated_at` | When it was written |
| `scan` | `started_at`, `finished_at` and `machines`: one entry per machine with `id`, `name`, `kind` (`mac`, `server`), `scanned_at`, `packages` and `status` (`ok`, `partial`, `unreachable`, `skipped` for a server a scheduled scan left out because connecting may ask for approval, plus `error` when it is not `ok` and, for a server, `error_code`, below; for a server, `distro`, its `PRETTY_NAME` from `/etc/os-release`, kept from its last full read). A machine that is not `ok` keeps its findings, and a server that is not `ok` keeps the `scanned_at` of its last full read, so that its data shows as out of date |
| `advisories` | `updated_at` and `sources`: `name`, `newest_modified`, `records` |
| `baseline_at` | When the first scan set the baseline; absent before it |
| `summary` | `verdict` (`urgent`, `warning`, `clear`), `packages` and `counts`: open findings per level (`urgent`, `warning`, `info`), and `not_verifiable`, `muted`, `accepted` and `resolved` (in the last 30 days). The engine computes the verdict with the rules of the menu bar icon, so the app, the CLI and the exit code always agree. Stale data is not in the verdict: it depends on the time of reading, so each reader derives it from `scan.finished_at` and `advisories.updated_at` (48 h and 24 h) |
| `sites` | Where findings are fixed. See below |
| `findings` | One per advisory group and package, per posture check, or per kind of outdated software. See below |
| `not_verifiable` | Checks that could not run: `machine`, `check`, `reason`, and `detail` when there is more to say. The engine adds `advisories:<ecosystem>` (`not_downloaded` or `unsupported`) for installed packages it cannot match, `advisories:<release>` for a server (`no_source` for a distribution without advisories, `not_downloaded`), `kev` when the KEV catalog is missing, and `folder` (`not_permitted`, the watched folder in `detail`) for a watched folder macOS does not let the engine list, such as a protected folder whose access the user denied, `missing` for one that is not there, such as on a disk that is not connected, or `unreadable` for one that gave another error; what they held stays as last read, `lockfile` (the file in `detail`; `unreadable` for one without permission, broken or still being written, or `cloud_only`), which stays as last read too, `lockfile:gradle` for Gradle builds (`no_lockfile`, or `unsupported` when they have a `gradle.lockfile`), `lockfile:requirements` for the `requirements*.txt` files with a package that has no exact version (`no_lockfile`), `lockfile:deno` for `deno.lock` files and `global:pnpm` for pnpm's global packages (`unsupported`), all with the count in `detail`, `gems:system-ruby` for the gems of Apple's Ruby (`system_ruby`), `extensions:<folder>` for the extensions in a folder of home, such as `.trae`, of an editor the engine does not know (`unknown_editor`), `mcp:unpinned` for MCP servers that run a package without an exact version (`unpinned`), with the count in `detail`, for this Mac or a server `posture:<rule>` (`requires_root` or `unsupported`, the reason in `detail`) for the posture rules it could not verify, and `exposure:ports` (`not_attributable`, the listening ports no package could be tied to in `detail`, as `tcp 80, tcp 443`) or `exposure` (`unreadable`) |
| `stale` | Only in `heedguard status --json`, never in the file: `true` when there is no scan yet, the last scan is over 48 h old or the advisories over 24 h. Absent otherwise |

**`error_code`.** Why a server was not read, so that the app says it in its language with its step; `error` keeps the sentence, in English. It is one of `key_rejected`, `agent_empty`, `no_agent`, `host_key_unknown`, `host_key_changed`, `unresolvable`, `unreachable`, `timeout`, `too_large`, `bad_output`, `other` (only `error` says more), `prompts`, for a `skipped` server, or `partial_read`, for a `partial` one. A reader that does not know a code shows `error`. This Mac has no `error_code`: its `error` only shows in Activity.

**One advisory in several packages.** A distribution publishes an advisory per source package, and `findings` has one per installed package built from it: `vim`, `vim-common` and `xxd`. The app and `heedguard status` show and count them as one row when they are on the same server, open, and with the same level, versions and fix. Here each keeps its ID and its decisions, and `summary.counts` counts each one. The app mutes all the findings of the row, with a decision each.

**Reasons.** The engine's sentences are in English. Those the app shows carry, beside the sentence, a list of `{ "code": "range_parent", "args": ["tar", "8.0.0", "electron-rebuild"] }`, so that the app says them in its language: `command_unavailable_reasons` beside `command_unavailable`, `command_note_reasons` beside `command_note`, and `detail_reasons` beside the `detail` of `not_verifiable`, `resolution` and the `resolution` lines of the activity log. The codes, their sentence and their arguments in order are in `internal/reason`, and `testdata/contract/reasons.json` has each code with its number of arguments, read by the tests of both sides. A code never changes its meaning or its arguments. In a posture location the first reason is the change to make and the rest, what failed. Arguments are outside data, shown as plain text. The list is absent in what an older engine wrote, and a reader that does not know one of its codes shows the sentence.

Engine text the app shows without a code, and why:

| Text | Why |
|---|---|
| `detail` that is a path, a port list or a name | It is data, not a sentence |
| `check` of a not verifiable item (`advisories:npm`) | An identifier, the same in the terminal |
| `error` of kind `other`, and any sentence whose error comes from the system or a library | Not the engine's words: shown as they came |
| Errors in Activity, with their source | A technical record, to search for and paste in an issue |
| The last line of a failed command (a scan, a mute, a setting) | The app checks what it sends; what is left is unexpected, and says the same as the terminal |

**Site.** `id` (stable within the file), `machine`, `kind` (`repo`, `global`, `formula`, `cask`, `app`, `system`, `server`: one per server, with `name` its alias and `path` its package database), `path`, `name`, `active` (repos only: activity in the last 90 days), `worktrees` (linked worktrees grouped into this repo), `muted_until` (when the whole repo is muted) and `command`, when one command fixes several findings at once (`template`, `text`, `fixes`: how many); it leaves out the locations with `test_data`.

**Finding.**

| Field | Meaning |
|---|---|
| `id` | Finding ID |
| `kind` | `advisory`, `malicious` (a `MAL-` record, or an advisory reviewed by GitHub that marks the installed release with CWE-506), `posture`, `outdated`, `eol`, `recent` (a release published a few days ago, by `checks.recent_days`; `published` says when. Informational, or a warning when it brings an install script. It is dropped, not `resolved`, when the days pass or the package changes) |
| `ecosystem`, `package` | For `advisory`, `malicious` and `outdated`. As in OSV (`npm`, `PyPI`, `Go`, `Homebrew`…) |
| `machine` | For a finding on a server: its alias. Each server has its own findings, matched in its release ecosystem (`Debian:13`, `Ubuntu:noble`…), and they are carried over while the server cannot be read |
| `check`, `machine` | For `posture`: the rule ID (`H-07`, `A3`…) and where it failed. Its locations are the files where the rule fails, with `fix_kind` `none` and the change to make in `command_unavailable`: the engine never edits them. For `outdated`: `outdated:cask` or `outdated:app`, one finding listing every outdated Homebrew cask or macOS app, at level `info`; each location has `package` (the cask token or the app's name), `version` (installed) and `latest`, and a cask's location the `brew-upgrade-cask` command. HeedGuard itself is `outdated:heedguard`, with `ecosystem` and `package` `HeedGuard`: `info` when there is a newer release, `urgent` with the reason `withdrawn_release` when the installed one was withdrawn; `latest` is absent when no release is safe to install. The newer release is not a problem of the installed one: while `open` or `resolved` it is in no count of `summary`, and the app and `heedguard status` say it in a line of its own. For `eol`: `eol:<runtime>:<line>` (`eol:node:18`), one Warning per runtime line without support, with `package` the runtime (`node`, `python`, `go`), `support` (`line`, `since` when known, `move_to` when known) and a location per install, `fix_kind` `none` and what to do in `command_unavailable` |
| `advisories` | The advisories behind it: `id`, `source` (`osv`, `homebrew`, `kev`, `sofa`, `almalinux` for an AlmaLinux advisory found for a Rocky Linux package…), `modified`. Grouped by shared aliases |
| `aliases` | Every ID and alias of the group, sorted |
| `level` | Current level |
| `level_reasons` | Why: `kev`, `malicious`, `exposed`, `critical`, `high`, `unscored`, `lowered_development`, `posture`, `outdated`, `withdrawn_release`, `eol`, `recent`, `install_script` (a `recent` release that brings one), and `test_data` when every location is a lockfile in test data: the level stays, `counts_for_icon` is false and it does not notify |
| `severity` | When the advisories have one: `cvss_vector`, `cvss_score`, `text` (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`), `from` (the advisory it came from) |
| `kev` | When the advisory is in CISA KEV: `added`, and `ids`, those of the group in the catalog |
| `fix` | `status` (`available`, `none_published`, `depends_on`), `versions` (fixed versions of all its locations, lowest first: which one fixes a location is in its `fixed`), `depends_on` (the package that blocks the fix) |
| `state` | Finding state |
| `decision` | When muted or accepted: `id` of the decision in `decisions.json`, `action`, `until`, `pending_confirmation`, and `repo`, the path of the muted repo, when the decision covers all of it |
| `new` | Not in the baseline |
| `counts_for_icon` | Whether it moves the icon; the app does not repeat that rule |
| `first_seen`, `last_seen` | Scans where it was seen first and last |
| `resolved_at`, `resolution` | For `resolved`: when, and `kind` (`upgraded`, `removed`, `config_fixed`, `malicious_uninstalled`) with `detail` |
| `withdrawn_reason` | For `withdrawn`: `advisory_withdrawn` or `no_longer_applies` |
| `support` | For `eol`: `line`, and `since` and `move_to` when the calendar says |
| `locations` | Where it is. See below |

**Location.** `machine`, `site` (a site `id`), `path` (the lockfile, receipt or binary), `version`, `package` and `latest` (only in `outdated` findings), `fixed` (the version that fixes this location: each installed branch has its own, and it is always above `version`; it is a later one than the lowest fix when that is still affected by other known advisories of the package; absent when none is published) and `fixed_major` (`true` when that is another major version, because the installed one has no fix; only for npm, PyPI, crates.io, RubyGems and Go), `test_data` (`true` when this location is a test input, by the rule of `level_reasons` `test_data`; the finding is test data only when every location is, and the others go first), `relation`, `scope`, `fix_kind`, and either `command` (`template`, `text`, and `paste`, `true` when it is a text to write in a file, so the site's command does not include it) or `command_unavailable` with the reason the template refused it, also in `command_unavailable_reasons` ("Reasons", above). `command_note` and `command_note_reasons` are no longer written: a fix that may change nothing without saying so has no command, and `command_unavailable` says its goal instead. Readers still accept them from older files. A location of a `malicious` finding where the package is no longer installed has `seen_from` and `seen_until` (local dates), the first and last scans that saw it there: it has no command, `fix_kind` is `none`, and it goes after those still installed ("History", below). A location of a `malicious` finding whose `version` the malware reports do not list, and only include by saying that every version is affected, has `named_versions`, the versions they do list (five at most), and `more_named`, how many were left out; the level is the same. A location of a `malicious` npm package in a project's lockfile has `install`, what the disk says of it when the match runs: `absent`, no copy is installed in the project, or `script`, there is a copy and it has an install script (`hasInstallScript` in the lockfile, or `preinstall`, `install` or `postinstall` in its `package.json`), which may have run. That it ran is never said, since no package manager leaves a trace of it: npm 11 runs the script and npm 12 blocks it, and both write the same. Absent when neither is known: a copy without an install script, one whose script pnpm noted that it blocked (`ignoredBuilds`), Yarn's Plug'n'Play, a copy that may be nested where the lockfile does not say, or another ecosystem. `unneeded` says that what is here could be removed instead of updated, as a fact and never as "you do not use it": `text`, `reasons` ("Reasons", above) and, when there is one apart from the fix, `command` (`template`, `text`), and `has_programs`, `true` for a formula with programs of its own, which the shell's history can say something of. It is a second way out: it changes no level, count or notification, and is not part of the site's command. Its codes are `unneeded_formula` (no other formula or cask installed with Homebrew depends on it, by the `runtime_dependencies` of every receipt; `brew-uninstall`), `unneeded_formula_used` and `unneeded_formula_unrun` (the same formula, once the shell's history has been looked at: its name and the local date it was last run, or the date the history goes back to when it is not in it; [below](#shell-history)), `unneeded_node` and `unneeded_node_newer` (a Node.js release of Volta that is not the default and that no project or tool asks for, the second when a later release of its line is installed too; `volta-remove-node`), also at the packages inside that release, and `idle_repo` (no activity in the repo or its worktrees for 180 days, with the local date of the last; no command). Absent when something needed to know could not be read, for a formula the shell's history has in the last 90 days, for a formula that is pinned, in several versions, with a service set up or that things outside Homebrew run on (languages and their version managers), for test data, for a malicious package and on servers. A runtime installed by Volta has `pinned_by`, what downloads its version again once it is removed: `{ "kind": "volta-tool", "name", "version", "path" }` for a global tool pinned to it (its file in `tools/user/packages`) and `{ "kind": "volta-project", "path" }` for a project whose `package.json` names it in `volta.node`, also through `volta.extends`; absent when nothing does. Yarn is never a `volta-tool`, and pnpm is not one once `platform.json` has a default pnpm: Volta runs them as package managers, so `volta install pnpm@V` would change the default pnpm. A `pnpm` tool left from before is `{ "kind": "volta-leftover", "name", "version", "path" }`: Volta still runs `pnpx` from it, on its Node, and the command removes it with `env -u VOLTA_FEATURE_PNPM volta uninstall 'pnpm'`, which keeps the default pnpm but also removes the `pnpm` link in Volta's `bin`, so the command puts it back with `ln -sf` to `volta-shim`. A runtime of nvm, fnm, mise, asdf or pyenv has `{ "kind": "runtime-default", "name", "version", "path" }` when it is the manager's default version: `name` is the manager, `version` what its file asks for (`22.22.2`, `3.12`) and `path` that file. It is left out when that also names the fixed version. A Python of uv, pyenv, mise or asdf has `{ "kind": "python-env", "path" }` for each virtual environment that runs on it, in the watched folders or where uv tool, pipx, Poetry, pipenv, virtualenvwrapper and pyenv-virtualenv keep theirs: removing it breaks them, so there is no command. An environment that names uv's link of the minor version, which moves to the new release, is not one. A runtime of nvm, fnm, mise, asdf, pyenv or uv has `{ "kind": "runtime-package", "name", "version", "path" }` for each package installed inside it, besides those it comes with: npm's global ones, what pip installed (only what was asked for, when pip marked it) and the programs of `go install` that mise and asdf keep there (without `version`). Removing the runtime deletes them, so there is no command. `template` is one of `npm-install`, `npm-install-dev`, `npm-update-package`, `pnpm-add`, `pnpm-add-dev`, `yarn-add`, `yarn-add-dev`, `bun-add`, `bun-add-dev`, `uv-add`, `uv-add-dev`, `poetry-add`, `poetry-add-dev`, `poetry-update-package`, `go-get`, `brew-upgrade`, `brew-cleanup` (an old version of a formula that has a fixed one beside it), `brew-upgrade-cask`, `editor-uninstall-extension`, `npm-install-global`, `volta-install`, for a malicious package `npm-uninstall`, `pnpm-remove`, `yarn-remove`, `bun-remove`, `uv-remove`, `uv-remove-dev`, `poetry-remove`, `poetry-remove-dev`, `npm-uninstall-global` and `volta-uninstall`, and on a server `apt-upgrade` (`sudo apt-get update && sudo apt-get install --only-upgrade`), `dnf-upgrade` (`sudo dnf upgrade`) and `apk-upgrade` (`sudo apk upgrade --update-cache`) with the server's packages to upgrade, run on that server, which are shell commands, or `requirements-line`, `yarn-resolutions`, `bun-overrides` and `mcp-pin` (the package spec, pinned to the fixed version, for an MCP server's arguments), which are text to paste into a file. A site's command has the template of its parts, or `combined` when it chains several.

Resolved findings stay for 30 days and then only remain in the activity log. Withdrawn ones stay 30 days after `last_seen`.

**Who writes it.** `heedguard scan` reads the Mac (installed software and the lockfiles under the watched folders), matches it and writes the file, `decisions.json`, `state.json` and the log in one run under the lock (`internal/scan`). It downloads nothing. `heedguard update` downloads advisories, by default only for the ecosystems the last scan found (every known one before the first scan, or those in `--ecosystems`), and when any changed it matches the inventory that scan saved again: the findings move, `scan` stays as it was and the log gets a `match` line, without reading the disk, except to look for the copies of a malicious npm package. The first scheduled run of another version of the engine does the same match, over all of the inventory and with nothing downloaded, so that nothing the old one wrote stays: right after an upgrade it still offered the release just installed. That saved inventory is `scan-input.json.gz` in the cache folder, internal and versioned like the advisory store: one JSON line per package after a header line that counts the packages per ecosystem, so that reading it never holds the whole document. The match after an update loads only the packages its changes can affect: every package of a subject one of whose records changed, the packages at the locations of the findings already in `findings.json`, and macOS, the casks and the apps. Matching is per subject and the inventory has not changed, so this writes the same files as matching every package (`TestScopedRematch`), with memory that grows with the findings and the changes rather than with the inventory.

`heedguard scan --finding F-…` (repeatable) checks those findings again after a fix: it reads only their lockfiles, their files of an agent's configuration, the installed software, this Mac's settings or their servers, takes the rest from the saved inventory, and applies the same life cycle. `scan` keeps the dates of the last full scan, except for the servers it read; the log gets the `resolution` lines and no `scan` line. What it read goes into the saved inventory, so the next match does not open the finding again. A location of the same package that the last scan did not see is not looked for; a file out of reach (a disk that is not connected, no permission, only in iCloud) keeps what the last scan saw; a server that does not answer is an error and changes nothing. Without a saved inventory it runs a full scan.

`heedguard scan --path PATH` (repeatable) reads again only the lockfiles, manifests or global folders (Homebrew's, npm's, the version managers', the editors' extensions…) that changed, whether new, changed or deleted, and leaves the findings a full scan would. A path is not trusted: the file is reached by the walk of a full scan, limited to the folders on the way to it, so exclusions hold and links are not followed; anything else is said to be left out. With a manifest, the lockfiles beside it and above it are read again, since it says how their packages are used; with a global folder, everything installed outside repos. A lockfile that cannot be read or parsed, such as one still being written, keeps what the last scan saw. `scan` keeps the dates of the last full scan, and the counts of files that cannot be verified stay as they were. The exit code is `3` when nothing could be read. Without a saved inventory it runs a full scan.

Before it writes anything, every scan and every match after an update runs the canary (`internal/scan/canary.go`): an embedded `package-lock.json` written to `canary/` in the cache folder and an in-memory advisory, `HEEDGUARD-CANARY-0001`, that must come out as one warning with its scope, an `npm-install` command and the summary to match. When it does not, the command exits 3 and no file changes. Nothing of it reaches these files.

**Exit codes of `heedguard status`**, from the file and the time of reading: `2` urgent, then `4` stale or no scan yet, then `1` warnings, then, with `--strict`, `5` when something is not verifiable; `0` otherwise. `3` is an error (an unreadable file, a wrong argument). Without `--json` it prints the verdict, the counts, when the data was read and the open findings that move the icon, grouped by site with their fix command, in English whatever the locale. Finding IDs are shown cut to `F-` and 6 characters.

**Life cycle** (`internal/findings`). Each scan compares its findings with the previous file. A finding seen again keeps `first_seen` (the earliest, when identities merged or split) and gets a new `last_seen`; a resolved or withdrawn one that is seen again is `open` again. A finding that is no longer seen is judged by the inventory, location by location: when every location now holds another version or none, it is `resolved` (`upgraded`, `removed`, or `malicious_uninstalled` for a malicious package, updated to a clean version or removed), with `detail` such as `0.1.7 → 0.1.12 in /path` and one `resolution` line in the log. When any location still holds the same version, nothing changed on the machine: it is `withdrawn`, with `advisory_withdrawn` when a withdrawn record shares its aliases and `no_longer_applies` otherwise, and no log line. A finding on a machine this scan could not read in full is carried over unchanged. A location with `seen_until` is judged by the history instead: while it is there the finding stays open, and once it is forgotten the finding is `resolved` as `malicious_uninstalled`.

## `decisions.json`

What the user decided. It cannot be regenerated, so it is kept apart from the findings.

| Field | Meaning |
|---|---|
| `updated_at` | Last write |
| `decisions` | List, oldest first |

**Decision.**

| Field | Meaning |
|---|---|
| `id` | `D-` and 10 characters of Crockford base32 |
| `target` | `finding` (a finding ID) or `repo` (`machine` and `path`) |
| `action` | `mute` or `accept_risk`. A repo can only be muted. An urgent finding only accepts `mute`, with `until` at most 30 days away |
| `reason` | Required. The user's text, at most 500 characters |
| `until` | Required for `mute`, absent for `accept_risk` |
| `created_at` | When it was taken |
| `level_at_decision` | The finding's level then. If the level rises, the decision reopens |
| `origin` | `via` (`app`, `cli`) and `interactive` (whether there was a terminal). `app` only when the engine's parent process passes `codesign --verify` with the app's requirement |
| `status` | `active`, `pending_confirmation` (a malicious or KEV finding muted from the CLI, waiting for the app), `expired`, `reopened`, `revoked` |
| `closed_at` | When it stopped being active |

When two findings merge, their decisions keep pointing to the old IDs: `state.json` maps absorbed IDs to the one that remains. When a finding splits, each new part gets a copy of its open decisions, with a new `id` and the same `level_at_decision`. Closed decisions are kept for 90 days, like the activity log.

A new decision on a finding or repo that already has an open one is refused: the open one is revoked first. A repo mute covers a finding only when every location is in that repo, and never covers an urgent finding: those are muted one by one, for at most 30 days. A mute ends at the start of its `until` date (local).

## `config.json`

The single configuration file. The app changes it only through `heedguard config`.

| Field | Meaning |
|---|---|
| `watched_folders` | Folders outside home to scan too, such as an external disk: `path`, `exclude` (extra names to skip). Home is always scanned (version 2) |
| `excluded_folders` | Absolute folders never scanned, inside home or a watched folder (version 2). Besides them, the walk always skips `~/Library`, every hidden folder directly in home (tool caches), `~/go/pkg`, macOS bundles (`.app`, `.photoslibrary`…), the system folders at the root of a volume (`.Trashes`, `.Spotlight-V100`…), and names such as `node_modules`, `.git`, `vendor` and virtual environments anywhere |
| `servers` | `alias` (of `~/.ssh/config`, or `[user@]server[:port]`, as the user wrote it), `mode` (`agentless`, `cli`), `deploy_paths` and `allow_prompts`: scheduled scans read it even if connecting may ask for approval. Absent means only manual scans read such a server |
| `schedule` | `advisories_on_power`, `advisories_on_battery`, `scan` as Go durations (`2h`, `6h`, `24h`), and `watch`: whether `run` reads what changed between scans (on when missing) |
| `triage` | `enabled`, `model`, `daily_cap` (findings per day) |
| `send_to_claude` | No longer used, and no command changes it: the app only copies the prompt for Claude. `target`: `desktop`, `off` or, in older files, `cli` |
| `test_data` | Folders inside a watched one that the user marked as test inputs with `config add-test-data`, which asks for the folder's name at a terminal. Findings only in lockfiles under them, malicious and KEV ones too, get `test_data`. Under `testdata`, `fixtures` or `__fixtures__` inside a repo that happens without marking, but not for malicious or KEV ones. Either way, not when `node_modules` or `.venv` is next to the lockfile. Optional |
| `checks` | `app_versions`: download Homebrew's list of casks to find outdated casks and apps. Off, `update` does not fetch it, and the next match forgets the `outdated` findings instead of resolving them. A missing key means on. `all_cves`: keep the list of every CVE, so that `check` can say what one is about when no advisory names it. Off, the next update deletes it. A missing key means on. `own_version`: download HeedGuard's [list of releases](#releasesjson). Off, `update` does not fetch it and the next match forgets its finding. A missing key means on. `recent_days`: for how many days a release is reported as just published, 7 when missing and 0 for never; more days take effect in the next scan. The dates come from what npm, pnpm, Yarn and Cargo keep on this Mac, and from the public lists of new releases of PyPI, Go and RubyGems; no registry is asked about a package. With 0 the lists are not downloaded. `shell_history`: look in the [shell's history](#shell-history) for when a formula that could be removed was last run. A missing key means on, but that the user has not been told yet: nothing is read until the key is `true` |

**Version 2** made home the default root. Migrating a version 1 file drops the watched folders inside home, with their excluded names, keeps those outside it and adds an empty `excluded_folders`; the scan writes it under the lock and keeps the old one as `config.json.v1.bak`. Readers of version 1 get it migrated in memory.

A missing file means the defaults: home scanned, no servers, the schedule above, triage off and every check of `checks` on.

`heedguard config [--json]` prints it (the defaults when it is missing). Changes take the lock, are checked in `internal/config` and log a `config` line:

- `add-folder PATH [--exclude NAME,NAME]`: an existing folder outside home, stored as its absolute path with symlinks resolved; not `/`, not one already watched or inside one; at most 100. Excludes are folder names, without slashes.
- `add-exclude PATH`: an existing folder inside home or a watched folder, not home itself; at most 100, and one inside an excluded folder is refused. It hides repos, so it needs a person at a terminal who types the folder's last name, or the app (its parent process signed as the app). It sends a notification.
- `remove-exclude PATH`: scans it again; it asks for nothing.
- `remove-folder PATH`: stops watching it, which a hostile process would want, so, like `add-exclude`, it needs a person at a terminal who types the folder's last name, or the app, which asks first; anything else is refused. It also sends a notification.
- `add-server SERVER [--deploy-path PATH,PATH]`: an alias of the user's SSH configuration, `server`, `user@server` or `user@server:port`, stored as written in `alias` with `mode` `agentless`; at most 50. User and server are letters, digits, `.`, `_` and `-`, never with a leading `-`; the port goes from 1 to 65535; an IPv6 address goes in brackets; `local` alone is this Mac's name and is refused. Anything else is refused without repeating it. HeedGuard does not parse `~/.ssh/config`: `ssh -G` says what the server means. When its output differs from that of a name nobody defines only in the name itself, the configuration does not name it, and a plain name gets a note, as it may be a mistyped alias. It prints where it will connect (`user@host:port`) and the `ProxyJump` or `ProxyCommand` it will go through. Deploy paths are absolute, of letters, digits, `.`, `_`, `-`, `@` and `+`, without `.` or `..` components; at most 16. They are not read yet.
- `remove-server SERVER`: like `remove-folder`, it needs a person at a terminal who types its name, or the app, and sends a notification. What `findings.json` had about it (findings, site, machine, checks that could not run) goes at once, forgotten rather than `resolved`, with no log line; every match does the same for any server that is not in the configuration. Its decisions stay, for if it is added again.
- `ssh-hosts [SERVER] [--json]`: changes nothing, takes no lock and does not connect; see [SSH hosts document](#ssh-hosts-document).
- `set KEY VALUE`: `schedule.advisories_on_power` and `schedule.advisories_on_battery` (15m to 24h), `schedule.scan` (1h to 168h), `schedule.watch` (`true` or `false`), `triage.enabled`, `triage.model` (a `claude-` model ID), `triage.daily_cap` (0 to 1000), and `checks.app_versions`, `checks.all_cves` and `checks.own_version` (`true` or `false`), `checks.recent_days` (0 to 30), and `checks.shell_history` (`true` or `false`), which applies to `findings.json` at once. Durations are stored normalized (`90m` → `1h30m0s`).

<a id="shell-history"></a>
**The shell's history** (`internal/shellhist`). When a match says that a Homebrew formula could be removed, and `checks.shell_history` is `true`, the engine looks for the names of the formula's programs (its `bin` and `sbin`) in `~/.zsh_history`, `~/.zhistory`, `~/.config/zsh/.zsh_history`, `~/.bash_history` and `~/.local/share/fish/fish_history`. It reads them line by line, the last 64 MB of each at most, and of a line it uses only its date and the words in the place of a command: `jq` in `cat x | jq .`, but not in `brew install jq`. Everything else is dropped, and no error or log line carries any of it. A formula run in the last 90 days loses its `unneeded`; of the others, `unneeded` says the day of the last run or, when the history goes back more than 90 days without one, since when there is history. Those dates in `findings.json` are all that is kept. Commands without a date are ignored, so with a history that has none nothing changes: fish always writes them, zsh with `EXTENDED_HISTORY` and bash with `HISTTIMEFORMAT`. A Node.js release of Volta is not looked up, as the history does not say which one ran.

Nothing is read before the user has been told: the app's first run has a switch for it, the app shows a note once on a Mac already set up, and `heedguard scan` at a terminal says it after the scan, with the command to turn it off. Each of them sets the key. Turned off, the dates go from `findings.json` at once, and a suggestion that a recent use had taken back returns with the next match.

**Scheduled runs** (`internal/schedule`). The app registers the LaunchAgent of its bundle, and launchd calls `heedguard run` every 4 minutes and at login, as a `Background` process with low-priority I/O and `nice` 10. `run` reads `schedule` and the power source (`pmset -g batt` and `pmset -g`; unknown counts as mains). An update is due when the interval for the current source has passed since the later of `last_update_attempt_at` and `last_update_at`; a scan, likewise with `scan`, and it does not start on battery below 20 % or in low power mode. When both are due the update skips its own match and the scan that follows logs what the new advisories brought. A run that finds the lock taken leaves the work to the other one.

Unless `schedule.watch` is off, when no scan is due `run` looks for what changed since the last scan or look: always on power, every 15 minutes on battery, never on battery below 20 % or in low power mode. `watch.gob.gz`, in the cache folder, has the ctime of every folder and lockfile the scan saw, taken before reading them, and of the receipts, manifests and package folders of what is installed outside repos (`internal/inventory/globaltimes.go`). `run` compares them, lists again only the folders that changed, and reads what is new, changed or gone as `scan --path` does, all in one go. Packages and versions that were nowhere on the Mac before are matched at once with the copy of the advisories there is, and their ecosystem goes to `advisories_wanted`. The same run then asks for its advisories, or the first one 15 minutes after they were last asked for: an incremental update of that ecosystem alone, which does not move `last_update_at`. The server sees the ecosystem, as in any update, and not the package. Without a connection the first match stands until the next update. The change times are replaced only after the match, so a run that fails finds the same changes again; its modification time says when it last looked. What is on a disk that is not connected stays as it was. Without the file, or when it is damaged or of another configuration, `run` scans everything instead, at most once an hour for this reason. A new Claude Code plugin waits for the daily scan. When looking fails, `not_verifiable` has the check `changes` with the reason `failed` until it works again.

The closed beta's command-line version installed an agent of its own, `~/Library/LaunchAgents/dev.heedguard.engine.plist`; nothing installs it any more, and `heedguard schedule` only removes or shows it. `schedule uninstall` unloads and removes it; `schedule retire` does the same for the app, says nothing when there is nothing to remove and otherwise appends a `config` line with `key` `schedule.phase1_agent`, `change` `removed` and the program it ran as `detail`; `schedule status` says whether it is installed and loaded, what it runs, launchd's last exit code and the last scan and update.

## `releases.json`

HeedGuard's own releases. It is not a file of the engine's folders: it is published on the main branch of the Homebrew tap (`heedguard/homebrew-tap`), and every update reads it unless `checks.own_version` is off. The request does not say which version is installed.

```json
{
  "kind": "heedguard-releases",
  "schema_version": 1,
  "updated": "2026-12-20T10:00:00Z",
  "latest": "0.2.0",
  "withdrawn": ["0.1.0"]
}
```

| Field | Meaning |
|---|---|
| `updated` | When the file changed. It cannot go back, nor be in the future |
| `latest` | The release to have. Absent when none is safe to install. It goes back only if the one before is in `withdrawn` |
| `withdrawn` | Releases that must not be used, and never `latest`. Required, may be empty |

Versions are `X.Y.Z` or `X.Y.Z-beta.N` (any lowercase word). At most 64 KB. Anything that does not fit rejects the whole file and keeps the copy.

## `progress/<pid>.json`

What a running `scan`, `update` or `run` is doing, for the app's summary line. Reading the Mac and the servers runs without the write lock, so progress has its own: each process writes `progress/<pid>.json` atomically and holds an exclusive `flock` on `progress/<pid>.lock` from start to end. A reader shows a file only while its lock is held; a process that dies releases it, so an abandoned file is never shown, and the next run deletes it. The process removes both files when it ends. A failure to write progress never stops the run.

| Field | Meaning |
|---|---|
| `pid` | The process |
| `command` | `scan`, `update` or `run` (the scheduled run, which may update and scan) |
| `phase` | `starting`, `inventory` (this Mac), `servers`, `advisories` or `match`. Readers say nothing for `starting` and for phases they do not know |
| `source` | With `advisories`, the ecosystem or source being downloaded (`npm`, `KEV`…) |
| `done`, `total` | Steps of the phase: servers read (they run in parallel), or the source's place in the list |
| `started_at`, `phase_at` | When the run and its current phase started |

## `state.json`

The engine's memory between runs. Only the engine reads it, except `decisions_sha256`, which the app compares.

| Field | Meaning |
|---|---|
| `identities` | One per finding ever seen: `id`, `ecosystem` and `package` (or `check` and `machine`), `aliases`, `minted_at`, `minted_from` (the advisory it was created from) and `absorbed` (IDs merged into it). |
| `baseline_at` | When the baseline was set |
| `advisory_watermarks` | Per source: `name`, `newest_modified`, `records` and `sha256` of the last accepted download. Neither the date nor the count may go back, except for a drop of up to 10% of the records that lasts 24 hours: while it is rejected, `drop` says `since` when and the `records` the source has. They live here and not in the cache, so that emptying the cache cannot reset them |
| `decisions_sha256` | Hash of `decisions.json` after the engine's last write |
| `last_scan_at`, `last_update_at` | Last successful scan and advisory update (an update with a source behind, `stale_index`, does not count) |
| `last_scan_attempt_at`, `last_update_attempt_at` | When `heedguard run` last tried each, successful or not, so that a failing task is retried at its own pace and not on every wake-up |
| `advisories_asked_at` | When each OSV ecosystem's advisories were last asked for, successful or not. Optional |
| `advisories_wanted` | OSV ecosystems with new packages since then, for `run` to ask for them before the next update. Optional |
| `rejected_advisories` | Advisories left out of the match because a range holds a version the ecosystem does not admit, by `id` and `modified`: each is logged once, and again only when the record changes. At most 1,000, oldest dropped. Optional |

Identities of findings that have been resolved or withdrawn for more than 90 days are dropped, and the absorbed IDs with them.

## History

`history.jsonl.gz` has what was installed on this Mac and is gone, so that an advisory that calls a version malicious after it was uninstalled still finds it. Only the engine reads it. It is gzip over one JSON object per line: the header, then one line per version and place.

| Field | Meaning |
|---|---|
| `ecosystem`, `package`, `version`, `path` | As the inventory had them |
| `source`, `manager`, `owner`, `repo` | What its site needs |
| `seen_from`, `seen_until` | Local dates of the first and last scans that saw it there. `seen_from` is no earlier than the oldest saved inventory |

Every scan, and every check of one finding, compares its inventory with the saved one before it matches. What is missing goes in; what is back comes out and keeps its `seen_from`. Entries are dropped 90 days after `seen_until`, when the user excludes their folder, and from the oldest over 100,000. It holds only npm, PyPI, Go, crates.io, RubyGems and editor extensions: nothing else has advisories of malware, so no server package is here. A version that a finding already called malicious while it was installed is left out: that finding resolves when it goes.

The match reads it for malware only: a vulnerability in something that is gone is not a finding. A damaged file reads as far as it can and is written again.

## Activity log

One file per day, `activity/YYYY-MM-DD.jsonl` (local date), one JSON object per line. Files older than 90 days are deleted, and the oldest go first if the folder passes 50 MiB (retention).

Every line has the header, `at`, `run` (an ID shared by the lines of one run) and `type`:

| `type` | Fields |
|---|---|
| `scan` | `machines` (`id`, `packages`, `status`, and `error` with the step that failed when it is not `ok`), `duration_ms`, `changes` (`installed`, `updated`, `removed`, as counts plus the first 50 of each) |
| `reread` | `changes`, as in `scan`: what `heedguard scan --path` changed in the inventory. No line when nothing did |
| `update` | `sources`: `name` (`osv-npm`, `osv-PyPI`, `osv-Go`, `osv-CPython`, `osv-VSCode`, `homebrew`, `nodejs`, `published-PyPI`, `published-Go`, `published-RubyGems` (new releases, not advisories: a failure does not count against `last_update_at`), `sofa-macOS`, `sofa-Safari`, `vsmarketplace`, `homebrew-casks` (the latest version of every cask, not advisories), `eol-node`, `eol-python`, `eol-go` (release calendars), `heedguard-releases` (HeedGuard's own; its failure does not make the advisories out of date), `kev`…), `mode` (`full`, `incremental`, `unchanged`, `stale_index`, `rejected`, `error`), `records_changed`, `records` (total kept), `records_skipped` (invalid or dated in the future, left out), `bytes`, `newest_modified`, `sha256`, `phases_ms` (milliseconds per phase: `download`, `parse_write` and `write` for a full download; `change_index`, `fetch`, `read` and `write` for an incremental one), and `error` when the mode is `rejected` or `error`. A rejected source keeps its previous copy and watermark. `stale_index` is an OSV change index older than the copy, served by a cache that has not caught up: not an error, nothing is taken from it, the next run tries again and `last_update_at` does not move |
| `match` | About the advisories an incremental update brought (a full download is the baseline and counts none): `new_advisories`, `not_installed` (count per ecosystem), `version_not_affected` (each: `advisory`, `package`, `version`, `affected`; at most 500), `muted`, `affecting`. Withdrawn advisories count in none of them |
| `identity` | `finding` (the ID that stays), `change` (`merged`: `from` lists the IDs absorbed into it; `split`: `from` lists the new IDs that inherit its decisions) |
| `resolution` | `finding`, `resolution` (as in the finding's `resolution.kind`), `detail` |
| `decision` | `decision` (as stored), `change` (`created`, `expired`, `reopened`, `revoked`, `confirmed`, `inherited`: a copy for a part of a finding that split), and `origin` (as in decisions), who made this change; absent when the engine did by itself |
| `config` | `key`, `origin` (as in decisions). Values are not logged, only which key changed |
| `claude` | `finding`, or `findings` with the IDs of a group, `detail`: where the prompt for Claude went: `clipboard`, or `desktop` and `cli` in lines of earlier versions, which could open Claude. Written by `heedguard log sent-to-claude`, which the app runs; the message is not logged |
| `triage` | Not written yet |
| `cve_list` | The list of every CVE was updated: `sources`, as in `update`, with one named `cvelist`. No finding comes from it, so its failures are `error` lines with `source` `cvelist` and never make the advisories out of date |
| `error` | `source` (`match`, `inventory`, `canary`, `advisory`…), `message`, and `check` for not-verifiable checks or, with `advisory`, the ID of an advisory left out of the match because its ranges cannot be compared, logged once per version of the record. In PyPI, a version of the shape `2.6.0-cu124`, which PEP 440 does not admit, is read as the build `2.6.0+cu124` of that release first. A `canary` error means the scan canary was not found and the run changed no file |

Nothing in the log is a secret: `store.AppendActivity` passes every line through `internal/redact` before writing, so it covers every writer. It replaces with `[redacted]`:

- tokens with a known shape: GitHub, GitLab, AWS access key IDs, Slack tokens and webhooks, Stripe, Google, Anthropic and OpenAI, npm, PyPI, DigitalOcean, SendGrid, JWTs and private key blocks;
- the password of a URL (`https://user:[redacted]@host`);
- the value assigned to a name that says it holds a secret (`DB_PASSWORD=`, `"api_key":`, `token:`), when it is at least 6 characters long.

Advisory IDs, run and finding IDs, hashes, paths and versions pass unchanged. A 52 KB line takes 0.24 ms.

The retention runs when the first line of a day is written. A last line without its newline is a write that a crash cut, and readers skip it.

`heedguard log [--since YYYY-MM-DD|7d|12h] [--json]` reads the log, by default for the last 7 days. It prints one line per run, such as `312 new advisories · 309 not installed · 3 versions not affected · 0 affect you`, or every line as stored with `--json`. Lines of a version it does not read are left out and counted on stderr.

## Inventory document

What `heedguard inventory --json` prints: on the Mac, and on a server when the engine reads it over SSH in `cli` mode. It never contains advisories, findings or state.

| Field | Meaning |
|---|---|
| `engine_version` | Version of the CLI that collected it |
| `collected_at` | When |
| `host` | `name`, `os` (`name`, `version`), `arch` |
| `roots` | Where each collector looked: `source`, `path`, `note` |
| `packages` | `ecosystem`, `name`, `version`, `source` (collector), `locations` (paths or `dpkg`, `rpm`), and when known `relation`, `scope`, `manager`, `tap`, `title`, `app_kind` |
| `rejected` | What a collector found and refused: `source`, `location`, `reason` |
| `not_verifiable` | `check`, `reason`, `detail` |
| `errors` | Collector errors as text |

The collectors report one location per package; the document groups the entries that differ only in their location, so a package installed in several places with the same version, relation and scope is one entry. `heedguard inventory [--json] [folder ...]` walks the folders given for lockfiles; without folders it lists only installed software. Measured on a developer's Mac with `~/Developer`: 101,130 locations in 16,372 entries, 12.6 MB, 5 s and 251 MB of memory.

## SSH hosts document

What `heedguard config ssh-hosts --json` prints (kind `ssh_hosts`), for "Add server" in the app. It is never stored or logged.

| Field | Meaning |
|---|---|
| `aliases` | Without `SERVER`: the plain names in the `Host` lines of `~/.ssh/config` and the files it includes, sorted, at most 500. They are suggestions: patterns, and an `Include` with tokens or variables, are left out, and what an alias means is always `ssh -G`'s answer |
| `host` | With `SERVER`: where `ssh -G` says it connects: `alias` (as it was asked), `host_name`, `user`, `port`, `via` (its `ProxyJump` or `ProxyCommand`) and `prompts`, why connecting may ask for approval. `not_configured` is true when nothing in the SSH configuration names it, so `ssh` takes it as a host name |

## Check document

What `heedguard check --json <advisory ID | ecosystem/package>` prints (kind `check`). It is built from `findings.json`, the last scan's saved inventory and the local copy of advisories, without the network, and is never stored.

| Field | Meaning |
|---|---|
| `engine_version` | Version of the CLI |
| `query` | `type` (`advisory` or `package`), and `advisory`, or `ecosystem` and `package`, as validated |
| `stale` | The data is out of date or there is no scan yet |
| `scan_at`, `advisories_at` | When the last scan finished and the advisories were last updated |
| `known` | For an advisory: a finding cites it or the local copy has it |
| `records` | Records of the local copy whose ID or alias it is: `id`, `ecosystem`, `packages`, `withdrawn` |
| `installed` | For a package: `machine`, `version` and `path` of each place the last scan found it |
| `findings` | The findings that cite it, in any state, as in `findings.json` |
| `not_verifiable` | For an installed package: why its advisories could not be checked |
| `answer` | For an advisory: the one answer to "does it affect me?", below |

`answer` has a `result` and its `reason`:

| `result` | `reason` | Meaning |
|---|---|---|
| `affected` | `findings` | An open finding cites it, also one whose mute waits for the app; `machines` has them |
| | `no_fix` | A server has it, its distribution has not published a fix and it is not severe (severe ones are findings); `installed` says where |
| `muted` | `muted` | It affects, and every finding that cites it is muted or accepted |
| `not_affected` | `not_installed`, `version` | Nothing it names is installed, or only in versions out of its ranges (`installed`) |
| | `resolved` | It did affect, and the finding is resolved |
| | `withdrawn` | Whoever published it withdrew it |
| `undetermined` | `no_scan`, `stale` | There is nothing to check it against, or it is out of date |
| | `not_read` | The last scan did not read some machine in full, or a server was added after it (`machines`) |
| | `not_verifiable` | Some machine has software whose advisories could not be checked, or a folder macOS does not let it read (`machines`) |
| | `not_comparable` | Its ranges or an installed version cannot be compared (`installed`) |
| | `pending_scan` | It affects an installed version, but is newer than the last match (`installed`) |
| `unknown` | `not_in_copy` | The local copy does not have it, which does not mean that it does not affect. For a CVE, one of the reasons below instead |
| | `not_covered` | The CVE exists, in `cve`, but no advisory of the copy names it: whether it affects cannot be checked |
| | `rejected` | The CVE was rejected: withdrawn, or a duplicate |
| | `not_listed` | The list of every CVE does not have it: it does not exist, or it is newer than the list |
| | `no_list`, `list_off` | The list is not downloaded yet, or `checks.all_cves` is off |

`cve`, with `not_covered` and `rejected`, is what the list of every CVE says of it, and nothing about this Mac: `id`, `rejected`, `published`, `updated`, `severity` (`LOW`, `MODERATE`, `HIGH` or `CRITICAL`, from the CVSS `score`), `products` (five at most: `vendor`, `product`, `versions` as `"1.2"`, `"<= 3.2.35"` or `">= 4.0, < 4.7"`, `all_versions`, and `more_versions` when some are left out or cannot be shown) and `more_products`, how many were left out. The engine validates and shortens every field; the title and the description are not kept.

What affects goes first, even over old data. `not_affected` is only said over a complete and current scan. `installed` has `machine`, `ecosystem`, `package` and `version`, 50 at most. `only_fixed`, with `not_affected`, lists the servers whose distribution publishes only advisories with a fix (Rocky Linux and AlmaLinux 10, and an Alpine its tracker has no data for) and does not have this one: a pending one would not show. Records of the servers' releases are looked up too. A reader shows a `reason` it does not know as its `result` alone.

The exit code is `status`'s over the open findings it cites, 4 also for an advisory that is `unknown` or `undetermined`, and 1 for `no_fix`.
