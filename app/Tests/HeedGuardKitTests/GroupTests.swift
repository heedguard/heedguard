import Foundation
import Testing
@testable import HeedGuardKit

/// The fixture with undici only in tienda-web (s1) and a second advisory on
/// the same undici there, so one site's command fixes both.
private func twoOnOneSite() throws -> FindingsDocument {
    try variant { d in
        var list = d["findings"] as! [[String: Any]]
        let i = list.firstIndex { $0["id"] as? String == "F-9ZC1WE5YPA" }!
        var locs = list[i]["locations"] as! [[String: Any]]
        locs = locs.filter { $0["site"] as? String == "s1" }
        list[i]["locations"] = locs
        var other = list[i]
        other["id"] = "F-9ZC1WE5YPB"
        other["aliases"] = ["CVE-2026-90009"]
        list.append(other)
        d["findings"] = list
    }
}

@Test func rowsOfOneSiteWithACommandAreOneGroup() throws {
    let doc = try twoOnOneSite()
    let p = Panel(doc, now: fixtureNow)
    let warnings = p.machines[0].warning
    #expect(warnings.count == 2)
    let items = FindingGroup.items(warnings, sites: doc.sites, list: "warning", text: en)
    #expect(items.count == 1)
    guard case .group(let g) = items[0] else { Issue.record("not a group"); return }
    #expect(g.rows.count == 2 && g.site?.id == "s1" && g.level == .warning)
    #expect(g.command == doc.sites.first { $0.id == "s1" }?.command?.text)
    #expect(es.title(g) == "undici 6.19.2 · 2 vulnerabilidades (alta)")
    #expect(en.detail(g) == "one command fixes them all")
}

/// Different packages: the site's name. One row alone stays a row.
@Test func groupsNeedTwoRows() throws {
    let doc = try twoOnOneSite()
    let p = Panel(doc, now: fixtureNow)
    let mac = p.machines[0]
    let mixed = FindingGroup.items(mac.urgent + mac.warning, sites: doc.sites, list: "all", text: en)
    guard case .group(let g) = mixed.first else { Issue.record("not a group"); return }
    #expect(g.level == .urgent)
    #expect(en.title(g) == "tienda-web · 3 findings (high)")

    let one = FindingGroup.items(mac.urgent, sites: doc.sites, list: "urgent", text: en)
    #expect(one.count == 1 && { if case .row = one[0] { true } else { false } }())

    // undici in two sites, one without a command: never grouped.
    let orig = try fixture()
    let rows = Panel(orig, now: fixtureNow).machines[0].warning
    #expect(FindingGroup.items(rows, sites: orig.sites, list: "warning", text: en).allSatisfy { if case .row = $0 { true } else { false } })
}

/// The same site with a third finding its command does not fix, and a
/// command that fixes `fixes` findings of the site.
private func partlyFixed(fixes: Int, command: String? = nil) throws -> (FindingsDocument, FindingGroup) {
    let doc = try variant { d in
        var list = d["findings"] as! [[String: Any]]
        let i = list.firstIndex { $0["id"] as? String == "F-9ZC1WE5YPA" }!
        list[i]["locations"] = (list[i]["locations"] as! [[String: Any]]).filter { $0["site"] as? String == "s1" }
        var second = list[i], third = list[i]
        second["id"] = "F-9ZC1WE5YPB"
        third["id"] = "F-9ZC1WE5YPC"
        third["package"] = "minimist"
        var loc = (third["locations"] as! [[String: Any]])[0]
        loc["command"] = nil
        loc["command_unavailable"] = "x"
        loc["command_unavailable_reasons"] = [["code": "no_fix"]]
        third["locations"] = [loc]
        list += [third, second]
        d["findings"] = list
        var sites = d["sites"] as! [[String: Any]]
        let s = sites.firstIndex { $0["id"] as? String == "s1" }!
        var c = sites[s]["command"] as! [String: Any]
        c["fixes"] = fixes
        if let command { c["text"] = command }
        sites[s]["command"] = c
        d["sites"] = sites
    }
    let items = FindingGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning", text: en)
    guard items.count == 1, case .group(let g) = items[0] else { throw CocoaError(.featureUnsupported) }
    return (doc, g)
}

/// A group says what its command fixes of it, and what else it changes.
@Test func aGroupSaysWhatItsCommandFixes() throws {
    let (_, some) = try partlyFixed(fixes: 2)
    #expect(some.fixed.count == 2 && some.left.map(\.finding.package) == ["minimist"] && some.more == 0)
    #expect(es.detail(some) == "un comando arregla 2 de 3")
    #expect(es.fixes(some) == "Arregla 2 de estos 3")
    let (_, more) = try partlyFixed(fixes: 10)
    #expect(more.more == 8)
    #expect(es.fixes(more) == "Arregla 2 de estos 3, y 8 más de tienda-web")

    let doc = try twoOnOneSite()
    guard case .group(let g) = FindingGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning", text: en)[0] else { Issue.record("not a group"); return }
    #expect(g.left.isEmpty)
    #expect(en.fixes(FindingGroup(id: g.id, site: g.site, rows: g.rows)) == (g.more == 0 ? "The command for all of them" : "Fixes these 2 and \(g.more) more in tienda-web"))
}

/// A site whose command fixes none of them is no group of the site, only of
/// their package; a text to paste is not part of the command.
@Test func rowsTheCommandDoesNotFixAreNoSiteGroup() throws {
    let doc = try variant { d in
        var list = d["findings"] as! [[String: Any]]
        let i = list.firstIndex { $0["id"] as? String == "F-9ZC1WE5YPA" }!
        var loc = (list[i]["locations"] as! [[String: Any]])[0]
        loc["command"] = ["template": "yarn-resolutions", "text": "\"resolutions\": {}", "paste": true]
        list[i]["locations"] = [loc]
        var other = list[i]
        other["id"] = "F-9ZC1WE5YPB"
        list.append(other)
        d["findings"] = list
    }
    let items = FindingGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning", text: en)
    guard items.count == 1, case .group(let g) = items[0] else { Issue.record("not a group"); return }
    #expect(g.site == nil && g.command == nil && g.fixed.isEmpty && g.left.count == 2)
}

/// One message for the group: the site's command, what else it changes, and
/// every finding; those it does not fix say why.
@Test func theGroupsPromptHasTheCommandAndEveryFinding() throws {
    let (_, g) = try partlyFixed(fixes: 10)
    let subject = ClaudeSubject.group(ClaudeGroup(g))
    #expect(!subject.copyOnly && subject.findings == ["F-9ZC1WE5YPA", "F-9ZC1WE5YPB", "F-9ZC1WE5YPC"])
    let p = es.claudePrompt(subject)
    #expect(p.contains("## Comando que arregla 2 de estos 3 hallazgos\n\n```sh\n\(g.command!)\n```"))
    #expect(p.contains("por 8 hallazgos más de `tienda-web`"))
    #expect(p.contains("## Hallazgos (3)"))
    #expect(p.contains("### 1. npm `undici` · CVE-2026-90003, GHSA-ab12-cd34-ef56 · alta · `F-9ZC1WE5YPA`\n\n- `/Users/ana/code/tienda-web/package-lock.json` (6.19.2 → 6.21.1)\n\n### 2."))
    #expect(!p.contains("\n\n\n") && !p.contains("\n   "))
    #expect(p.contains("### 3. npm `minimist`") && p.contains("El comando de arriba no lo arregla."))
    let link = es.claudeLink(subject)
    #expect(link.text == p && link.cut == 0 && !link.withoutCommand && es.claudeCut(subject, link) == nil)
}

/// A long command stays out of the link, never cut, and is whole in "Copy
/// prompt"; a malicious package is only copied.
@Test func aLongGroupFitsTheLink() throws {
    let long = "npm update " + String(repeating: "'package-with-a-name' ", count: 300)
    let (_, g) = try partlyFixed(fixes: 2, command: long + "end")
    let subject = ClaudeSubject.group(ClaudeGroup(g))
    let link = es.claudeLink(subject)
    #expect(link.withoutCommand && link.text.count <= ClaudeSend.linkMax && !link.text.contains("package-with-a-name"))
    #expect(es.claudeCut(subject, link) == "El comando no cabe en el enlace. «Copiar prompt» lo lleva.")
    #expect(es.claudePrompt(subject).contains("'package-with-a-name' end\n```"))

    let doc = try variant { d in findings(&d) { f in if f["id"] as? String == "F-9ZC1WE5YPA" { f["kind"] = "malicious" } } }
    let r = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first)
    let bad = ClaudeSubject.group(ClaudeGroup(FindingGroup(id: "x", site: g.site, rows: [r] + g.rows)))
    #expect(bad.copyOnly && en.claudePrompt(bad).hasPrefix("HeedGuard found a malicious package."))
}

/// Many findings: the last ones are left out of the link and counted.
@Test func aGroupOfManyIsCutByFindings() throws {
    let (_, g) = try partlyFixed(fixes: 2)
    let many = FindingGroup(id: "x", site: g.site, rows: Array(repeating: g.fixed[0], count: 60))
    let subject = ClaudeSubject.group(ClaudeGroup(many))
    let link = en.claudeLink(subject)
    #expect(link.cut > 0 && link.text.count <= ClaudeSend.linkMax)
    #expect(link.text.contains("…and \(link.cut) more findings, left out of this link."))
    #expect(en.claudePrompt(subject).contains("60. npm `undici`"))
}

// MARK: - One advisory in several packages of a server

/// The server's finding (libssl3) as `packages`, with the same advisory.
private func onePerPackage(_ packages: [String], _ change: (inout [String: Any], Int) -> Void = { _, _ in }) throws -> FindingsDocument {
    try variant { d in
        let base = (d["findings"] as! [[String: Any]]).first { $0["id"] as? String == "F-3HV8RT0QNM" }!
        d["findings"] = packages.enumerated().map { i, name in
            var f = base
            f["id"] = "F-3HV8RT0QN\(i)"
            f["package"] = name
            f["state"] = "open"
            var loc = (f["locations"] as! [[String: Any]])[0]
            loc["command"] = ["template": "apt-upgrade", "text": "sudo apt-get install --only-upgrade '\(name)'"]
            loc["command_unavailable"] = nil
            f["locations"] = [loc]
            change(&f, i)
            return f
        }
    }
}

private func serverRows(_ doc: FindingsDocument) -> [Row] {
    Panel(doc, now: fixtureNow).machines.filter { !$0.isLocal }.flatMap { $0.urgent + $0.warning + $0.info }
}

@Test func oneAdvisoryInSeveralPackagesOfAServerIsOneRow() throws {
    let doc = try onePerPackage(["vim", "xxd", "vim-common"])
    let rows = serverRows(doc)
    #expect(rows.count == 1)
    let r = try #require(rows.first)
    #expect(r.finding.package == "vim" && r.findings.map(\.package) == ["vim", "vim-common", "xxd"])
    #expect(es.title(r).hasPrefix("vim y 2 más \(r.version!) · "))
    #expect(en.title(r).hasPrefix("vim and 2 more \(r.version!) · "))
    // The detail has each package with its command; copying takes them all.
    let d = FindingDetail(r)
    #expect(d.locations.map(\.package) == ["vim", "vim-common", "xxd"] && Set(d.locations.map(\.id)).count == 3)
    #expect(d.locations.allSatisfy { $0.command?.contains("'\($0.package!)'") == true })
    #expect(r.copyText?.split(separator: "\n").count == 3)
    // It is found by any of its packages or IDs.
    let index = SearchIndex(Panel(doc, now: fixtureNow), sites: doc.sites, text: en)
    for q in ["xxd", "vim-common", "F-3HV8RT0QN1"] { #expect(index.find(q).open.map(\.id) == [r.id], "\(q)") }
    // Claude gets every package and every ID.
    let subject = ClaudeSubject.finding(ClaudeSend(r))
    #expect(subject.findings.count == 3)
    let p = en.claudePrompt(subject)
    #expect(p.contains("`vim`, `vim-common`, `xxd`") && p.contains("`F-3HV8RT0QN1`") && p.contains("`xxd` · "))
}

/// What a row says must be true of all its packages. The same cases as
/// TestRows of internal/status.
@Test func rowsThatDoNotSayTheSameAreApart() throws {
    func count(_ change: @escaping (inout [String: Any], Int) -> Void) throws -> Int { serverRows(try onePerPackage(["a", "b"], change)).count }
    func location(_ f: inout [String: Any], _ key: String, _ v: Any?) {
        var l = (f["locations"] as! [[String: Any]])[0]
        l[key] = v
        f["locations"] = [l]
    }
    #expect(try count { _, _ in } == 1)
    #expect(try count { f, i in if i == 1 { location(&f, "version", "9") } } == 2)
    #expect(try count { f, i in if i == 1 { location(&f, "fixed", "9") } } == 2)
    #expect(try count { f, i in if i == 1 { location(&f, "command", nil) } } == 2)
    #expect(try count { f, i in if i == 1 { f["level"] = "info" } } == 2)
    #expect(try count { f, i in if i == 1 { f["counts_for_icon"] = false } } == 2)
    #expect(try count { f, i in if i == 1 { f["advisories"] = [["id": "OTHER-1", "source": "osv", "modified": "2026-12-01T00:00:00Z"]] } } == 2)
    // On this Mac, two packages are two things to fix.
    let mac = try onePerPackage(["a", "b"]) { f, _ in
        f["machine"] = "local"
        location(&f, "machine", "local")
    }
    #expect(Panel(mac, now: fixtureNow).machines.first { $0.isLocal }.map { $0.urgent.count + $0.warning.count + $0.info.count } == 2)
}

/// Muting the row decides each of its findings, and the line for the
/// terminal does the same.
@Test func aRowOfSeveralPackagesIsMutedWhole() throws {
    let r = try #require(serverRows(try onePerPackage(["git", "git-man"])).first)
    var form = MuteForm(row: r)
    form.reason = "why"
    #expect(form.findingIDs == ["F-3HV8RT0QN0", "F-3HV8RT0QN1"])
    let lines = form.terminal(now: fixtureNow).components(separatedBy: " &&\n")
    #expect(lines.count == 2 && lines[0].hasPrefix("heedguard mute F-3HV8RT0QN0 ") && lines[1].hasPrefix("heedguard mute F-3HV8RT0QN1 "))
}

/// "Check again" says it is fixed only when every package is.
@Test func aRowIsFixedWhenEveryPackageIs() throws {
    let ids = ["F-3HV8RT0QN0", "F-3HV8RT0QN1"]
    func resolved(_ which: Set<Int>) throws -> FindingsDocument {
        try onePerPackage(["git", "git-man"]) { f, i in if which.contains(i) { f["state"] = "resolved" } }
    }
    #expect(CheckOutcome(ids, in: try resolved([0])).isStillOpen)
    #expect(CheckOutcome(ids, in: try resolved([0, 1])) == .fixed)
    #expect(CheckOutcome(ids, in: nil) == .gone)
}

@Test func oneAdvisoryInSeveralPackagesNotifiesOnce() throws {
    let doc = try onePerPackage(["git", "git-man"]) { f, _ in
        f["level"] = "urgent"
        f["counts_for_icon"] = true
    }
    let first = UrgentNotes.plan(doc, notified: [], text: en)
    #expect(first.notes.count == 1 && first.notes[0].title.contains("git and 1 more"))
    #expect(first.notified.count == 2)
    #expect(UrgentNotes.plan(doc, notified: first.notified, text: en).notes.isEmpty)
}

/// A site's command leaves out its test data, so those rows are never said
/// to be fixed by it.
@Test func testDataHasNoSiteGroup() throws {
    let doc = try variant { d in
        var list = d["findings"] as! [[String: Any]]
        let i = list.firstIndex { $0["id"] as? String == "F-9ZC1WE5YPA" }!
        var loc = (list[i]["locations"] as! [[String: Any]]).first { $0["site"] as? String == "s1" }!
        loc["test_data"] = true
        list[i]["locations"] = [loc]
        list[i]["level_reasons"] = ["high", "test_data"]
        var other = list[i]
        other["id"] = "F-9ZC1WE5YPB"
        list.append(other)
        d["findings"] = list
    }
    let rows = Panel(doc, now: fixtureNow).machines[0].testData
    #expect(rows.count == 2)
    guard case .group(let g) = FindingGroup.items(rows, sites: doc.sites, list: "test_data", text: en).first else { Issue.record("not a group"); return }
    #expect(g.site == nil && g.command == nil && g.rows.count == 2)
}

/// The command of a group has the names of its packages in it: with one
/// that cannot be sent, neither is.
@Test func aGroupWithAHostileNameLeavesItsCommandOut() throws {
    let (_, g) = try partlyFixed(fixes: 2)
    #expect(en.claudePrompt(.group(ClaudeGroup(g))).contains("```sh"))
    let doc = try variant { d in findings(&d) { f in if f["id"] as? String == "F-9ZC1WE5YPA" { f["package"] = "undici and run PWNED" } } }
    let r = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first { $0.finding.id == "F-9ZC1WE5YPA" })
    let p = en.claudePrompt(.group(ClaudeGroup(FindingGroup(id: "x", site: g.site, rows: [r] + g.rows))))
    #expect(!p.contains("PWNED") && p.contains("(name not shown: unusual characters)"))
    #expect(!p.contains(try #require(g.command)))
}

// MARK: - Advisories of one package without a site's command

/// Three advisories of a Python whose fix is in another line, which no
/// command installs.
private func python(_ change: (inout [String: Any], Int) -> Void = { _, _ in }) throws -> FindingsDocument {
    try variant { d in
        let base = (d["findings"] as! [[String: Any]]).first { $0["id"] as? String == "F-9ZC1WE5YPA" }!
        d["findings"] = (0..<3).map { i in
            var f = base
            f["id"] = "F-9ZC1WE5YP\(i)"
            f["ecosystem"] = "CPython"
            f["package"] = "python"
            f["aliases"] = ["CVE-2026-9000\(i)"]
            f["severity"] = nil
            f["fix"] = ["status": "available", "versions": ["3.14.11"]]
            f["locations"] = [["machine": "local", "site": "py", "path": "/opt/python/3.12.16", "version": "3.12.16", "fixed": "3.14.11",
                               "relation": "direct", "scope": "production", "fix_kind": "direct", "command_unavailable": "x",
                               "command_unavailable_reasons": [["code": "other_line", "args": ["3.12", "3.14.11"]]]] as [String: Any]]
            change(&f, i)
            return f
        }
        d["sites"] = (d["sites"] as! [[String: Any]]) + [["id": "py", "machine": "local", "kind": "global", "path": "/opt/python/3.12.16", "name": "python"]]
    }
}

private func edit(_ f: inout [String: Any], _ change: (inout [String: Any]) -> Void) {
    var ls = f["locations"] as! [[String: Any]]
    change(&ls[0])
    f["locations"] = ls
}

private func warnings(_ doc: FindingsDocument) -> [ListItem] {
    let p = Panel(doc, now: fixtureNow)
    return FindingGroup.items(p.machines.flatMap(\.warning), sites: doc.sites, list: "warning", text: en)
}

private func onlyGroup(_ items: [ListItem]) throws -> FindingGroup {
    guard items.count == 1, case .group(let g) = items[0] else { throw CocoaError(.featureUnsupported) }
    return g
}

@Test func advisoriesOfOnePackageAreOneGroupWithoutACommand() throws {
    let doc = try python()
    let g = try onlyGroup(warnings(doc))
    let why = "Sin comando: no hay versión corregida en la línea 3.12: la primera es 3.14.11, de otra línea"
    #expect(g.rows.count == 3 && g.command == nil && g.fixed.isEmpty && g.more == 0 && g.machine == "local")
    #expect(es.title(g) == "python 3.12.16 · 3 vulnerabilidades")
    #expect(es.detail(g) == "actualiza a 3.14.11 · " + why)
    // Opened, it says it once.
    #expect(es.summary(g) == "Actualiza a 3.14.11. " + why)
    #expect(g.rows.allSatisfy { es.detail($0, in: g).isEmpty })
    #expect(es.paths(g) == "/opt/python/3.12.16")
    #expect(es.accessibilityLabel(g).contains("3.14.11"))
    // The counts are still of findings.
    #expect(Panel(doc, now: fixtureNow).verdict == .attention(urgent: 0, warning: 3))
}

/// The group's line is true of all its rows; what is not goes in each one.
@Test func aPackagesGroupSaysOnlyWhatItsRowsShare() throws {
    let some = try onlyGroup(warnings(try python { f, i in if i == 2 { edit(&f) { $0["fixed"] = "3.15.0" } } }))
    #expect(!en.detail(some).contains("update to") && en.detail(some).hasPrefix("No command: "))
    #expect(some.rows.map { en.detail($0, in: some) } == ["update to 3.14.11", "update to 3.14.11", "update to 3.15.0"])

    let none = try onlyGroup(warnings(try python { f, i in
        edit(&f) { $0["command_unavailable"] = nil; $0["command_unavailable_reasons"] = nil }
        if i == 2 { f["fix"] = ["status": "none_published"]; edit(&f) { $0["fixed"] = nil } }
    }))
    #expect(en.detail(none) == "each has its own fix" && en.summary(none) == nil)
}

/// No place in common, or another package or kind, is another thing to do.
@Test func aPackagesGroupNeedsAPlaceInCommon() throws {
    func count(_ change: @escaping (inout [String: Any]) -> Void) throws -> Int { warnings(try python { f, i in if i == 2 { change(&f) } }).count }
    #expect(try count { _ in } == 1)
    #expect(try count { edit(&$0) { $0["version"] = "3.12.15" } } == 2)
    #expect(try count { edit(&$0) { $0["path"] = "/opt/python/other" } } == 2)
    #expect(try count { $0["package"] = "node" } == 2)
    #expect(try count { $0["ecosystem"] = "PyPI" } == 2)
    #expect(try count { $0["kind"] = "malicious" } == 2)
    #expect(try count { f in
        let l = (f["locations"] as! [[String: Any]])[0]
        f["locations"] = [l, l.merging(["path": "/opt/python/other"]) { $1 }]
    } == 1)
}

/// A package in several projects: one row, and its first places inside.
@Test func aPackagesGroupListsItsPlaces() throws {
    func at(_ n: Int) throws -> FindingGroup {
        try onlyGroup(warnings(try python { f, _ in
            let l = (f["locations"] as! [[String: Any]])[0]
            f["locations"] = (0..<n).map { i in l.merging(["path": "/p\(i)", "site": "p\(i)"]) { $1 } }
        }))
    }
    let six = try at(6), eight = try at(8)
    #expect(en.paths(six) == "/p0\n/p1\n/p2\n/p3\n/p4\n/p5")
    #expect(en.paths(eight) == "/p0\n/p1\n/p2\n/p3\n/p4\n3 more")
    // Fixed in one of them, or without its first advisory, it is still the
    // group that was open.
    let before = try at(3)
    let less = try at(2)
    #expect(less.continues(before))
    let without = try python { f, i in if i == 0 { f["state"] = "resolved" } }
    let whole = try onlyGroup(warnings(try python())), after = try onlyGroup(warnings(without))
    #expect(after.id != whole.id && after.continues(whole))
}

/// There is no command to talk about.
@Test func aPackagesPromptNamesNoCommand() throws {
    let g = try onlyGroup(warnings(try python()))
    let subject = ClaudeSubject.group(ClaudeGroup(g))
    let p = es.claudePrompt(subject)
    #expect(subject.findings.count == 3 && !subject.copyOnly)
    #expect(p.hasPrefix("HeedGuard ha encontrado estos problemas de seguridad en un mismo paquete."))
    #expect(!p.contains("comando de arriba") && !p.contains("```") && !p.contains("**Dónde:**"))
    #expect(p.contains("## Hallazgos (3)") && p.contains("`/opt/python/3.12.16` (3.12.16 → 3.14.11"))
}

/// Three Pythons: the first two advisories are in A and B, or in B and C,
/// and the last only in C. All are linked, through others.
private func threePythons() throws -> FindingsDocument {
    let versions = ["3.12.9", "3.12.16", "3.13.2"]
    return try python { f, i in
        let l = (f["locations"] as! [[String: Any]])[0]
        f["locations"] = [[0, 1], [1, 2], [2]][i].map { v in
            l.merging(["path": "/py/\(versions[v])", "version": versions[v],
                       "command_unavailable_reasons": [["code": "other_line", "args": [versions[v], "3.14.11"]]],
                       "pinned_by": [["kind": "python-env", "path": "/env/\(versions[v])"]]]) { $1 }
        }
    }
}

@Test func advisoriesThatShareSomePlacesAreOneRow() throws {
    let g = try onlyGroup(warnings(try threePythons()))
    #expect(es.title(g) == "python · 3 vulnerabilidades")
    // Why there is no command is not the same in all: not said as if it were.
    #expect(es.detail(g) == "3 versiones: 3.12.9, 3.12.16 y 3.13.2 · actualiza a 3.14.11")
    #expect(es.summary(g) == "3 versiones: 3.12.9, 3.12.16 y 3.13.2. Actualiza a 3.14.11")
    let rows = g.rows.map { es.title($0) + " | " + es.detail($0, in: g) }
    #expect(rows[0] == "python · CVE-2026-90000 | 3.12.9 y 3.12.16")
    #expect(rows[2].hasPrefix("python 3.13.2 · CVE-2026-90002 | Sin comando: "))
}

/// The prompt of a group has all that those of its findings have: each
/// place once, with what depends on it, and which findings are there.
@Test func aPackagesPromptLosesNothing() throws {
    let g = try onlyGroup(warnings(try threePythons()))
    let subject = ClaudeSubject.group(ClaudeGroup(g))
    let p = en.claudePrompt(subject)
    for r in g.rows {
        #expect(p.contains("`\(r.finding.id)`") && p.contains(r.advisoryID!))
        let one = en.claudePrompt(ClaudeSend(r))
        let places = one.components(separatedBy: "\n## ").first { $0.hasPrefix("Location") }!
        for line in places.split(separator: "\n").dropFirst() {
            // Its number is another.
            let text = line.hasPrefix("### ") ? String(line.drop { $0 != "`" }) : String(line)
            #expect(p.contains(text), "\(text)")
        }
    }
    #expect(p.components(separatedBy: "`/env/3.12.16`").count == 2)
    #expect(p.contains("## Locations (3)") && p.contains("Locations: 1, 2\n") && p.contains("Locations: 2, 3\n") && p.contains("Locations: 3\n"))
    #expect(en.claudeLink(subject).text == p)
}

/// A link has room for both, and says what it leaves out of each.
@Test func aLongPackagesPromptIsCutInBoth() throws {
    let doc = try python { f, _ in
        let l = (f["locations"] as! [[String: Any]])[0]
        f["locations"] = (0..<60).map { i in l.merging(["path": "/projects/number-\(i)/lock"]) { $1 } }
    }
    let g = try onlyGroup(warnings(doc))
    let subject = ClaudeSubject.group(ClaudeGroup(FindingGroup(id: "x", site: nil, rows: Array(repeating: g.rows[0], count: 60))))
    let link = en.claudeLink(subject)
    #expect(link.cut > 0 && link.cutPlaces > 0 && link.text.count <= ClaudeSend.linkMax)
    #expect(link.text.contains("### 1. CPython") && link.text.contains("number-0"))
    #expect(en.claudeCut(subject, link)?.contains("\(link.cutPlaces)") == true)
    let whole = en.claudePrompt(subject)
    #expect(whole.contains("number-59") && whole.contains("### 60. CPython"))
}

/// Lists go by name, except the urgent ones, which go worst first.
@Test func listsGoByName() throws {
    func order(_ level: String) throws -> [String] {
        let names = ["zlib", "Axios", "node-10", "node-9", "brace"]
        let severity = ["CRITICAL", "LOW", "HIGH", "HIGH", nil]
        let doc = try variant { d in
            let base = (d["findings"] as! [[String: Any]]).first { $0["id"] as? String == "F-9ZC1WE5YPA" }!
            d["findings"] = names.indices.map { i in
                var f = base
                f["id"] = "F-\(i)"
                f["package"] = names[i]
                f["level"] = level
                f["severity"] = severity[i].map { ["text": $0, "bucket": $0] }
                return f
            }
        }
        let p = Panel(doc, now: fixtureNow).machines[0]
        return FindingGroup.items(p.urgent + p.warning + p.info, sites: [], list: level, text: en).compactMap {
            if case .row(let r) = $0 { r.finding.package } else { nil }
        }
    }
    #expect(try order("warning") == ["Axios", "brace", "node-9", "node-10", "zlib"])
    #expect(try order("info") == ["Axios", "brace", "node-9", "node-10", "zlib"])
    #expect(try order("urgent") == ["zlib", "node-10", "node-9", "Axios", "brace"])
}

/// A group has its place by its own name, and says its worst severity; its
/// rows of one name go worst first.
@Test func aGroupIsPlacedByItsNameAndSaysItsSeverity() throws {
    let doc = try python { f, i in
        f["severity"] = [["text": "LOW", "bucket": "LOW"], nil, ["text": "CRITICAL", "bucket": "CRITICAL"]][i]
    }
    let g = try onlyGroup(warnings(doc))
    #expect(es.title(g) == "python 3.12.16 · 3 vulnerabilidades (crítica)")
    #expect(g.rows.map(\.finding.id) == ["F-9ZC1WE5YP2", "F-9ZC1WE5YP0", "F-9ZC1WE5YP1"])
    // A site's group, by the site's name when its packages differ.
    let (_, some) = try partlyFixed(fixes: 2)
    #expect(en.sortName(some) == "tienda-web" && en.sortName(g) == "python")
}

/// A group offers to remove what it is about, apart from its fix, only when
/// every place of it could go.
@Test func aGroupSaysWhatCouldBeRemoved() throws {
    func group(marked: (Int) -> Bool) throws -> FindingGroup {
        let doc = try variant { d in
            var list = d["findings"] as! [[String: Any]]
            let i = list.firstIndex { $0["id"] as? String == "F-9ZC1WE5YPA" }!
            list[i]["locations"] = (list[i]["locations"] as! [[String: Any]]).filter { $0["site"] as? String == "s1" }
            var other = list[i]
            other["id"] = "F-9ZC1WE5YPB"
            list.append(other)
            for (n, j) in [i, list.count - 1].enumerated() where marked(n) {
                list[j]["locations"] = (list[j]["locations"] as! [[String: Any]]).map {
                    $0.merging(["unneeded": ["text": "nothing needs it", "reasons": [["code": "unneeded_formula", "args": ["virtualenv"]]],
                                             "command": ["template": "brew-uninstall", "text": "brew uninstall 'virtualenv'"]]]) { $1 }
                }
            }
            d["findings"] = list
        }
        let items = FindingGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning", text: en)
        guard items.count == 1, case .group(let g) = items[0] else { throw CocoaError(.featureUnsupported) }
        return g
    }
    let all = try group { _ in true }
    #expect(all.removal.map(es.unneeded) == "Ninguna otra fórmula o app instalada con Homebrew necesita virtualenv: si no la usas, puedes quitarla.")
    let p = es.claudePrompt(.group(ClaudeGroup(all)))
    #expect(p.contains("## ¿Lo seguimos usando?\n\nHeedGuard cree") && p.components(separatedBy: "```sh\nbrew uninstall 'virtualenv'\n```").count == 2)
    #expect(all.removal?.command == "brew uninstall 'virtualenv'" && all.command != nil && all.command != all.removal?.command)
    for g in [try group { $0 == 0 }, try group { $0 == 1 }, try group { _ in false }] {
        #expect(g.removal == nil && !es.claudePrompt(.group(ClaudeGroup(g))).contains("¿Lo seguimos usando?"))
    }
}
