import Foundation
import Testing
@testable import HeedGuardKit

/// An answer of the engine, with no more than what a case needs.
private func check(_ result: String, _ reason: String, more: String = "", findings: String = "[]",
                   scan: String = "2026-12-09T09:40:00Z", advisories: String = "2026-12-09T09:12:00Z") throws -> AdvisoryCheck {
    try AdvisoryCheck.read("""
    {"kind":"check","schema_version":1,"query":{"type":"advisory","advisory":"CVE-2026-1"},"scan_at":"\(scan)","advisories_at":"\(advisories)",
     "findings":\(findings),"answer":{"result":"\(result)","reason":"\(reason)"\(more)}}
    """)
}

@Test func theExampleAffectsAndLeadsToItsFinding() throws {
    let c = try AdvisoryCheck.read(String(decoding: contractFixture("check-v1.json"), as: UTF8.self))
    #expect(c.id == "CVE-2026-90002")
    #expect(es.answer(c) == "Te afecta")
    #expect(en.answer(c) == "It affects you")
    #expect(es.answerReason(c) == "")
    #expect(c.step(now: fixtureNow) == nil)
    let row = try #require(c.rows.first)
    #expect(row.machine == "web-01" && row.level == .urgent && !row.commands.isEmpty)
    // The same row as the panel's: it opens the same detail.
    let panel = Panel(try fixture(), now: fixtureNow)
    #expect(panel.machines.flatMap(\.urgent).contains { $0.id == row.id })
}

@Test func theExampleThatDoesNotAffectSaysItsVersionsAndDates() throws {
    let c = try AdvisoryCheck.read(String(decoding: contractFixture("check_not_affected-v1.json"), as: UTF8.self))
    #expect(es.answer(c) == "No te afecta")
    #expect(es.answerReason(c) == "La versión que tienes no está entre las afectadas: lodash 4.17.21 en este Mac. En web-01, la distribución solo publica avisos que ya tienen corrección: uno pendiente no se vería.")
    #expect(en.answerReason(c).hasPrefix("The version you have is not among the affected ones: lodash 4.17.21 on this Mac."))
    #expect(es.answerDates(c, now: fixtureNow).contains("Último escaneo") && es.answerDates(c, now: fixtureNow).contains("avisos actualizados"))
    #expect(c.rows.isEmpty && c.step(now: fixtureNow) == nil)
}

@Test func eachAnswerHasItsTextAndItsStep() throws {
    let cases: [(String, String, String, AdvisoryCheck.Step?)] = [
        ("unknown", "not_in_copy", "No consta", .update),
        ("unknown", "not_listed", "No consta", .update),
        ("unknown", "no_list", "No consta", nil),
        ("unknown", "list_off", "No consta", nil),
        ("unknown", "not_covered", "Existe, pero no se puede comprobar si te afecta", nil),
        ("unknown", "rejected", "El CVE fue rechazado", nil),
        ("not_affected", "not_installed", "No te afecta", nil),
        ("not_affected", "withdrawn", "No te afecta", nil),
        ("affected", "no_fix", "Te afecta", nil),
        ("muted", "muted", "Te afecta, y lo tienes silenciado", nil),
        ("undetermined", "no_scan", "Se conoce, pero no se sabe si te afecta", .scan),
        ("undetermined", "not_read", "Se conoce, pero no se sabe si te afecta", .scan),
        ("undetermined", "pending_scan", "Se conoce, pero no se sabe si te afecta", .scan),
        ("undetermined", "not_verifiable", "Se conoce, pero no se sabe si te afecta", nil),
        ("undetermined", "not_comparable", "Se conoce, pero no se sabe si te afecta", nil),
        ("undetermined", "stale", "Se conoce, pero no se sabe si te afecta", .scan),
    ]
    for (result, reason, title, step) in cases {
        let c = try check(result, reason, more: #","machines":["local","web-01"],"installed":[{"machine":"local","ecosystem":"npm","package":"a","version":"1.0"}]"#)
        #expect(es.answer(c) == title)
        #expect(c.step(now: fixtureNow) == step, "\(reason)")
        #expect((reason == "muted") == es.answerReason(c).isEmpty, "\(reason)")
        #expect(!es.answerReason(c).contains("check.") && !es.answerReason(c).contains("%"), "\(reason)")
    }
    #expect(try es.answerReason(check("undetermined", "not_read", more: #","machines":["local","web-01"]"#)).hasSuffix("en: este Mac y web-01."))
    // Old advisories are updated; an old inventory is scanned.
    #expect(try check("undetermined", "stale", advisories: "2026-12-01T09:00:00Z").step(now: fixtureNow) == .update)
    // A reason newer than the app says nothing wrong.
    #expect(try es.answerReason(check("undetermined", "new_reason")) == "")
}

@Test func aCVEThatCannotBeCheckedSaysWhatItIsAbout() throws {
    let c = try AdvisoryCheck.read(String(decoding: contractFixture("check_cve-v1.json"), as: UTF8.self))
    #expect(c.id == "CVE-2026-90010" && c.rows.isEmpty && c.step(now: fixtureNow) == nil)
    #expect(es.cveLines(c) == ["Example Corp Example Forms: <= 3.2.35", "Example Suite: >= 4.0, < 4.7 · 5.1 · y otras", "Example Server: todas las versiones",
                               "2 más", "Gravedad: crítica (CVSS 9,8)", "Publicado el 8 de diciembre de 2026"])
    #expect(en.cveLines(c).suffix(2) == ["Severity: critical (CVSS 9.8)", "Published on December 8, 2026"])
    #expect(es.answerAnnouncement(c).contains("Example Forms"))
    // It never says that it affects the user, nor that it does not.
    for t in [es, en] {
        let said = ([t.answer(c), t.answerReason(c)] + t.cveLines(c)).joined(separator: " ")
        #expect(!said.contains("No te afecta") && !said.contains("Te afecta") && !said.contains("does not affect you") && !said.contains("It affects you"))
    }
    #expect(try es.cveLines(check("unknown", "rejected", more: "}, \"cve\":{\"id\":\"CVE-2026-1\",\"rejected\":true")).isEmpty)
}

@Test func resolvedSaysWhen() throws {
    let f = #"[{"id":"F-2RJ7KA1FTW","kind":"vulnerability","package":"undici","level":"warning","state":"resolved","resolved_at":"2026-12-08T09:00:00Z","locations":[]}]"#
    let c = try check("not_affected", "resolved", more: #","machines":["local"]"#, findings: f)
    #expect(es.answerReason(c) == "Te afectaba, y quedó resuelto el 8 de diciembre de 2026.")
    #expect(en.answerReason(c).contains("December 8, 2026"))
    #expect(es.answerAnnouncement(c).hasPrefix("CVE-2026-1: No te afecta. Te afectaba"))
}

@Test func mutedFindingsOpenToo() throws {
    let f = #"[{"id":"F-2RJ7KA1FTW","kind":"vulnerability","package":"undici","level":"warning","state":"muted","decision":{"id":"D-1","action":"mute","until":"2027-01-01"},"locations":[{"machine":"local","version":"1.0"}]}]"#
    let c = try check("muted", "muted", findings: f)
    #expect(c.rows.map(\.id) == ["F-2RJ7KA1FTW@local"])
    #expect(es.decision(c.rows[0]).contains("2027"))
}

@Test func findsTheIDsInWhatIsPasted() {
    #expect(AdvisoryCheck.ids(in: "CVE-2026-1234, cve-2026-1234; GHSA-jfhr-wxyz-cdef\nPYSEC-2026-12 ALSA-2026:1234") ==
            ["CVE-2026-1234", "GHSA-jfhr-wxyz-cdef", "PYSEC-2026-12", "ALSA-2026:1234"])
    #expect(AdvisoryCheck.ids(in: "¿Nos afecta esto? (CVE-2026-1). Mira https://nvd.nist.gov/vuln/detail/CVE-2026-2?x=1 y «USN-7000-1».") ==
            ["CVE-2026-1", "CVE-2026-2", "USN-7000-1"])
    #expect(AdvisoryCheck.ids(in: "a zero-day, --json -x-1 $(rm -rf ~) npm/lodash") == [])
    #expect(AdvisoryCheck.ids(in: "") == [])
}

@Test func asksTheEngineOnlyForAnID() throws {
    let engine = Engine(executable: URL(fileURLWithPath: "/x/heedguard"))
    #expect(try engine.check(advisory: "CVE-2026-1").arguments == ["check", "--json", "CVE-2026-1"])
    for bad in ["", "--strict", "npm/lodash", "CVE-2026-1 x", "CVE-2026-1\n", String(repeating: "A", count: 300) + "-1"] {
        #expect(throws: InvocationError.badID(bad)) { try engine.check(advisory: bad) }
    }
}
