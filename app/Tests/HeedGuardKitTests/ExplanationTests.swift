import Foundation
import Testing
@testable import HeedGuardKit

private let repoRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

private func finding(kind: String = "advisory", _ reasons: [String], fix: String? = "available", dependsOn: String? = "next",
                     install: String? = nil, state: String = "open") throws -> FindingsDocument.Finding {
    var f: [String: Any] = ["id": "F-1", "kind": kind, "level": "warning", "level_reasons": reasons,
                            "state": state]
    if let install { f["locations"] = [["machine": "local", "path": "/r/a/package-lock.json", "version": "1.0.0", "install": install]] }
    if let fix { f["fix"] = ["status": fix, "depends_on": dependsOn as Any] }
    return try JSONDecoder().decode(FindingsDocument.Finding.self, from: JSONSerialization.data(withJSONObject: f))
}

/// The engine's own list: a reason added there without a text here fails.
@Test func everyReasonOfTheEngineIsExplained() throws {
    let go = try String(contentsOf: repoRoot.appendingPathComponent("internal/level/level.go"), encoding: .utf8)
    let reasons = Set(go.matches(of: /\bReason[A-Za-z]+\s*=\s*"([a-z_]+)"/).map { String($0.1) })
    #expect(reasons.count >= 11)
    #expect(reasons == Set(PanelText.explainedReasons))
    for r in reasons {
        for t in [en, es] {
            let text = try #require(t.explanation(try finding([r])))
            #expect(!text.contains("explain."), "\(r): \(text)")
        }
    }
}

@Test func everyKindOfTheEngineIsExplained() throws {
    let go = try String(contentsOf: repoRoot.appendingPathComponent("internal/contract/contract.go"), encoding: .utf8)
    let line = try #require(go.firstMatch(of: /json:"kind"` \/\/ (advisory,[a-z, ]+)/))
    let kinds = line.1.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    #expect(kinds.count >= 5)
    for k in kinds {
        // Every kind but an advisory has its reason, of the same name.
        let f = try finding(kind: k, k == "advisory" ? [] : [k], fix: k == "advisory" ? "available" : nil)
        #expect(en.explanation(f) != nil, "\(k)")
        #expect(es.explanation(f) != nil, "\(k)")
    }
}

@Test func reasonsAreSaidGravestFirst() throws {
    // The engine's order does not matter.
    let text = try #require(es.explanation(try finding(["lowered_development", "critical", "exposed"])))
    let at = try ["escucha en la red", "Severidad crítica", "dependencia de desarrollo"].map {
        try #require(text.range(of: $0)).lowerBound
    }
    #expect(at == at.sorted())
}

@Test func aMaliciousPackageSaysWhatIsKnownOfItsCopy() throws {
    #expect(try #require(en.explanation(try finding(kind: "malicious", ["malicious"]))).contains("may have run"))
    let ran = try #require(en.explanation(try finding(kind: "malicious", ["malicious"], fix: "none_published", install: "script")))
    #expect(ran.contains("may have run") && ran.contains("It has an install script"))
    // It is uninstalled: no word about waiting for a fix.
    #expect(!ran.contains("No version fixes it"))
    let f = try finding(kind: "malicious", ["malicious"], fix: "none_published", install: "absent")
    #expect(try #require(es.explanation(f)).contains("ninguna copia instalada"))
    let row = try #require(Panel.rows(f).first)
    #expect(es.detail(row) == "Solo en el lockfile, sin instalar · quítalo del proyecto")
}

@Test func aHijackedReleaseWithACleanOneIsUpdated() throws {
    let f = try JSONDecoder().decode(FindingsDocument.Finding.self, from: JSONSerialization.data(withJSONObject: [
        "id": "F-1", "kind": "malicious", "level": "urgent", "level_reasons": ["malicious"], "state": "open",
        "fix": ["status": "available", "versions": ["0.7.30"]],
    ] as [String: Any]))
    let text = try #require(en.explanation(f))
    #expect(text.contains("update to the clean version") && text.contains("rotate the credentials"))
    #expect(!text.contains("uninstall"))
}

@Test func withoutASimpleFixItSaysWhatToDoMeanwhile() throws {
    #expect(try #require(en.explanation(try finding([], fix: "none_published"))).contains("review date"))
    #expect(try #require(en.explanation(try finding([], fix: "depends_on"))).contains("another dependency"))
    // A running kernel has a fixed version and no package to wait for.
    #expect(en.explanation(try finding([], fix: "depends_on", dependsOn: nil)) == nil)
    // KEV stays urgent without a fix.
    for fix in ["none_published", "depends_on"] {
        let kev = try #require(en.explanation(try finding(["kev"], fix: fix)))
        #expect(kev.contains("urgent") && kev.contains("mitigation") && !kev.contains("informational"))
    }
}

@Test func noReasonWithAFixIsModerateOrLow() throws {
    #expect(try #require(en.explanation(try finding([]))).hasPrefix("Moderate or low severity"))
    let test = try #require(en.explanation(try finding(["test_data"])))
    #expect(test.hasPrefix("Moderate or low severity") && test.contains("test data"))
    #expect(!(try #require(en.explanation(try finding(["high"]))).contains("Moderate")))
}

@Test func nothingIsSaidOfWhatIsGoneOrUnknown() throws {
    #expect(en.explanation(try finding(["high"], state: "resolved")) == nil)
    #expect(en.explanation(try finding(["high"], state: "withdrawn")) == nil)
    #expect(en.explanation(try finding(kind: "future", ["newer_reason"], fix: nil)) == nil)
}

/// Malware that was uninstalled before its advisory came out: what to do is
/// about credentials, never uninstalling or a fix.
@Test func malwareThatWasInstalledSaysSo() throws {
    func decode(_ locations: String) throws -> FindingsDocument.Finding {
        try JSONDecoder().decode(FindingsDocument.Finding.self, from: Data("""
        {"id": "F-1", "kind": "malicious", "level": "urgent", "level_reasons": ["malicious"], "state": "open", "ecosystem": "npm",
         "package": "evil", "counts_for_icon": true, "locations": [\(locations)]}
        """.utf8))
    }
    let was = """
    {"machine": "local", "site": "S-1", "path": "/r/a/package-lock.json", "version": "6.6.6", "fix_kind": "none", "seen_from": "2026-09-02",
     "seen_until": "2026-09-04", "command_unavailable": "x", "command_unavailable_reasons": [{"code": "malicious_past", "args": ["2026-09-02", "2026-09-04"]}]}
    """
    let past = try decode(was)
    let row = try #require(Panel.rows(past).first)
    let d = FindingDetail(row)
    #expect(past.past && !d.canCheck && d.canDecide)
    #expect(es.title(row) == "evil 6.6.6 · paquete malicioso, ya no está instalado")
    #expect(es.detail(row) == "Revisa y rota credenciales")
    #expect(try #require(en.explanation(past)).contains("no longer installed"))
    #expect(!en.facts(d).contains("6.6.6"))
    #expect(try #require(es.unavailable(d.locations[0], in: d)).contains("lo vio del 2026-09-02 al 2026-09-04"))
    let prompt = en.claudePrompt(ClaudeSend(past))
    #expect(prompt.contains("no longer installed") && !prompt.contains("Help me remove it"))

    // Still installed elsewhere: that comes first and is what to fix.
    let both = try decode(#"{"machine": "local", "site": "S-2", "path": "/r/b/package-lock.json", "version": "6.6.5", "fix_kind": "none"},"# + was)
    let r = try #require(Panel.rows(both).first)
    #expect(!both.past && r.version == "6.6.5" && FindingDetail(r).canCheck)
    #expect(en.detail(r) == "Uninstall it")
    #expect(FindingDetail(r).locations.map(\.path) == ["/r/b/package-lock.json", "/r/a/package-lock.json"])
    #expect(FindingDetail(r).locations.map(\.id) == [0, 1])
}

/// The advisory lists other versions and includes this one only by saying
/// "every version": it stays urgent, and the detail says so.
@Test func malwareThatNamesOtherVersionsSaysSo() throws {
    func decode(_ locations: String) throws -> FindingsDocument.Finding {
        try JSONDecoder().decode(FindingsDocument.Finding.self, from: Data("""
        {"id": "F-1", "kind": "malicious", "level": "urgent", "level_reasons": ["malicious"], "state": "open", "ecosystem": "npm",
         "package": "p", "locations": [\(locations)]}
        """.utf8))
    }
    let other = #"{"machine": "local", "path": "/r/a/package-lock.json", "version": "4.0.0", "named_versions": ["4.0.1", "4.0.2"], "more_named": 3}"#
    let listed = #"{"machine": "local", "path": "/r/b/package-lock.json", "version": "4.0.1"}"#
    let f = try decode(other)
    #expect(try #require(en.explanation(f)).hasPrefix("The advisory only names 4.0.1, 4.0.2 (+3), and you have 4.0.0."))
    #expect(try #require(es.explanation(f)).contains("solo nombra 4.0.1, 4.0.2 (+3) y tú tienes 4.0.0"))
    #expect(en.claudePrompt(ClaudeSend(f)).contains("`4.0.1, 4.0.2 (+3)`, not `4.0.0`"))

    // What is known to be malicious is still said first.
    let text = try #require(en.explanation(try decode(listed + "," + other)))
    #expect(text.hasPrefix("This version was published") && text.contains("names 4.0.1, 4.0.2 (+3), not 4.0.0"))
    #expect(!(try #require(en.explanation(try decode(listed))).contains("names")))
}
