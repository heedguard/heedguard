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
    let items = SiteGroup.items(warnings, sites: doc.sites, list: "warning")
    #expect(items.count == 1)
    guard case .group(let g) = items[0] else { Issue.record("not a group"); return }
    #expect(g.rows.count == 2 && g.site.id == "s1" && g.level == .warning)
    #expect(g.command == doc.sites.first { $0.id == "s1" }?.command?.text)
    #expect(es.title(g) == "undici 6.19.2 · 2 vulnerabilidades")
    #expect(en.detail(g) == "one command fixes them all")
}

/// Different packages: the site's name. One row alone, or a site without a
/// command, stays a row.
@Test func groupsNeedTwoRowsAndACommand() throws {
    let doc = try twoOnOneSite()
    let p = Panel(doc, now: fixtureNow)
    let mac = p.machines[0]
    let mixed = SiteGroup.items(mac.urgent + mac.warning, sites: doc.sites, list: "all")
    guard case .group(let g) = mixed.first else { Issue.record("not a group"); return }
    #expect(g.level == .urgent)
    #expect(en.title(g) == "tienda-web · 3 findings")

    let one = SiteGroup.items(mac.urgent, sites: doc.sites, list: "urgent")
    #expect(one.count == 1 && { if case .row = one[0] { true } else { false } }())

    // undici in two sites, one without a command: never grouped.
    let orig = try fixture()
    let rows = Panel(orig, now: fixtureNow).machines[0].warning
    #expect(SiteGroup.items(rows, sites: orig.sites, list: "warning").allSatisfy { if case .row = $0 { true } else { false } })
}

/// The same site with a third finding its command does not fix, and a
/// command that fixes `fixes` findings of the site.
private func partlyFixed(fixes: Int, command: String? = nil) throws -> (FindingsDocument, SiteGroup) {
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
    let items = SiteGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning")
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
    guard case .group(let g) = SiteGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning")[0] else { Issue.record("not a group"); return }
    #expect(g.left.isEmpty)
    #expect(en.fixes(SiteGroup(id: g.id, site: g.site, rows: g.rows)) == (g.more == 0 ? "The command for all of them" : "Fixes these 2 and \(g.more) more in tienda-web"))
}

/// A site whose command fixes none of them is not a group; a text to paste
/// is not part of the command.
@Test func rowsTheCommandDoesNotFixAreNoGroup() throws {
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
    let items = SiteGroup.items(Panel(doc, now: fixtureNow).machines[0].warning, sites: doc.sites, list: "warning")
    #expect(items.count == 2)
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
    let bad = ClaudeSubject.group(ClaudeGroup(SiteGroup(id: "x", site: g.site, rows: [r] + g.rows)))
    #expect(bad.copyOnly && en.claudePrompt(bad).hasPrefix("HeedGuard found a malicious package."))
}

/// Many findings: the last ones are left out of the link and counted.
@Test func aGroupOfManyIsCutByFindings() throws {
    let (_, g) = try partlyFixed(fixes: 2)
    let many = SiteGroup(id: "x", site: g.site, rows: Array(repeating: g.fixed[0], count: 60))
    let subject = ClaudeSubject.group(ClaudeGroup(many))
    let link = en.claudeLink(subject)
    #expect(link.cut > 0 && link.text.count <= ClaudeSend.linkMax)
    #expect(link.text.contains("…and \(link.cut) more findings, left out of this link."))
    #expect(en.claudePrompt(subject).contains("60. npm `undici`"))
}
