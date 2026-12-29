---
title: "1,001 findings, 93 places to fix"
date: 2026-12-27
description: "What the first scan of one developer's Mac found, and why a list of vulnerabilities is the wrong thing to show."
---

Before writing HeedGuard, we wanted to know what an honest scan of a developer's Mac looks like. So we built a throwaway prototype and ran it on one: the Mac of HeedGuard's author, used every day for work, with dozens of repos and AI coding agents.

It gave us 1,001 findings. One was urgent. This is what we learned from the other thousand.

## What we counted

The prototype read the npm, pnpm and Yarn lockfiles in the projects folder, the npm packages installed globally and the Homebrew formulae. It matched them, on that Mac, with public advisories from [OSV](https://osv.dev) and Homebrew, and with [CISA's catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of vulnerabilities known to be exploited.

A finding is one advisory in one package, however many times that package is installed. We ran it on December 11, 2026.

| | Findings |
|---|---|
| All | 1,001 |
| In that catalog of exploited vulnerabilities | 1 |
| Known malicious packages | 0 |
| With a fix, in something still in use | 466 |

"Still in use" means installed on the system, or in a repo with activity in the last 90 days.

## A stricter filter was not enough

The usual answer to a long list is to filter by severity. We tried a strict filter: only exploited vulnerabilities, malicious packages, and high or critical ones with a fix in something still in use. That left 221.

Then we also left out the fixes that need more than an update, because another package does not accept the fixed version, and the ones where we could not tell. That left 141. Nobody reads 141 alerts on a Tuesday morning, and by then we were hiding things that had an easy fix.

## Count places, not advisories

Those 466 findings were in 93 places: 58 global npm packages, 26 lockfiles and 9 Homebrew formulae.

That is a different problem. One old lockfile can hold dozens of findings, and you don't fix them one at a time: you go to that repo and update. For 240 of the 466, about half, the fixed version already fit the ranges that the project declared. Refreshing the lockfile was enough.

A list of advisories tells you how bad things look. A list of places tells you what to do next.

## Your agents make copies

We had to leave something out to get to 1,001. The Mac had 239 lockfiles, and 178 of them were in git worktrees: extra checkouts of a repo that was already there. Almost all had been made by a coding agent, to work on several tasks at once.

Each copy repeats the findings of its repo. A scanner that does not know what a worktree is reports the same package again for every task you gave to an agent.

## Most of it was asleep

With the worktrees out, 80% of the places where a vulnerable package appeared inside a repo were in repos with no activity for 90 days. They are worth knowing about, above all if one of them is still deployed somewhere. They are not worth an interruption.

## What HeedGuard does with this

- **It groups by place.** You see a repo and the command that fixes what it can there, not a row for each advisory.
- **A worktree counts as part of its repo.**
- **Quiet repos stay folded.** They are still checked, but they do not change the icon.
- **The first scan is the starting point.** What was already there is in the list, and only what comes later changes the icon. Urgent findings are the exception: they always count.
- **Only urgent findings send a notification**, once each: a vulnerability known to be exploited, a critical one in something exposed to the network, or a malicious package.

Nothing is hidden to make the number look better. The whole list is there when you want it.

## What this does not prove

It is one Mac, on one day, and its owner works mostly with npm. Yours will give other numbers. The prototype also read less than HeedGuard does today: no Python, Go, Rust or Ruby, no language runtimes and no servers. And a finding means that a vulnerable version is installed, not that somebody can exploit it on your machine.

## Try it without HeedGuard

You can use the same idea with the tools you have. In a repo you still work on, this updates what fits the ranges you declared:

```
npm audit fix
```

Without `--force`, it does not go outside those ranges. It does change your lockfile, so run your tests afterwards. It also sends the names and versions of the repo's packages to the npm registry, which is how `npm audit` works.

And this lists the worktrees of a repo, in case an agent left some behind:

```
git worktree list
```

HeedGuard is [open source](https://github.com/heedguard/heedguard) and only reads: the commands are always yours to run. You can [install it with Homebrew](https://github.com/heedguard/heedguard#install). What it cannot see is in [its limits](https://github.com/heedguard/heedguard/blob/main/docs/limits.md).
