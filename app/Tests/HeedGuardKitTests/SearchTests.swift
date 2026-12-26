import Foundation
import Testing
@testable import HeedGuardKit

private func index(_ t: PanelText = es) throws -> SearchIndex {
    let doc = try fixture()
    return SearchIndex(Panel(doc, now: fixtureNow), sites: doc.sites, text: t)
}

private func ids(_ r: SearchResult) -> [String] { r.open.map(\.finding.id) + r.resolved.map(\.finding.id) }

/// The search of the panel: every word, in any field, case and
/// accents aside.
@Test func searchFindsByEveryWordInAnyField() throws {
    let i = try index()
    #expect(ids(i.find("undici")) == ["F-9ZC1WE5YPA"])
    #expect(ids(i.find("UNDICI old-landing")) == ["F-9ZC1WE5YPA"])
    #expect(ids(i.find("undici web-01")).isEmpty)
    // A project, a machine and a path.
    #expect(Set(ids(i.find("tienda-web"))) == ["F-7KQ2M9X4BD", "F-9ZC1WE5YPA", "F-2RJ7KA1FTW"])
    #expect(Set(ids(i.find("poetry.lock"))) == ["F-6PB3XD8VWE"])
    // Muted and resolved ones too, the resolved last.
    #expect(ids(i.find("H-07")) == ["F-0M4T6GH2KS"])
    #expect(i.find("path-to-regexp").resolved.map(\.finding.id) == ["F-2RJ7KA1FTW"])
    #expect(i.find("   ").count == 0 && i.find("zzz-nothing").count == 0)
}

/// A pasted message with IDs finds those that have any of them, whatever
/// else it says.
@Test func searchWithAdvisoryIDsFindsAnyOfThem() throws {
    let i = try index()
    let r = i.find("Mira esto: CVE-2026-90003 y también dsa-6101-1, ¿nos afecta?")
    #expect(Set(ids(r)) == ["F-9ZC1WE5YPA", "F-3HV8RT0QNM"])
    #expect(ids(i.find("GHSA-37ch-88jc-xwx2")) == ["F-2RJ7KA1FTW"])
}

/// The findings an answer already shows are not listed again.
@Test func matchesLeaveOutTheRowsOfTheAnswers() throws {
    let r = try index().find("CVE-2026-90003 dsa-6101-1")
    let shown = try #require(r.open.first { $0.finding.id == "F-3HV8RT0QNM" })
    #expect(ids(r.without([shown.id])) == ["F-9ZC1WE5YPA"])
    #expect(r.without([]) == r && r.without(Set(r.open.map(\.id))).count == 0)
}

@Test func searchIgnoresAccentsAndTheTitleLanguage() throws {
    let doc = try variant { d in findings(&d) { f in
        if f["id"] as? String == "F-9ZC1WE5YPA" { f["package"] = "café-lib" }
    } }
    let i = SearchIndex(Panel(doc, now: fixtureNow), sites: doc.sites, text: en)
    #expect(ids(i.find("CAFE")) == ["F-9ZC1WE5YPA"])
}
