import Foundation
import Testing
@testable import HeedGuardKit

/// The String Catalog: every string in English and Spanish, every key the
/// code asks for present, and the text rules of the interface.
private struct Catalog: Decodable {
    struct Entry: Decodable { let localizations: [String: Localization] }
    struct Localization: Decodable {
        let stringUnit: Unit?
        let variations: Variations?
    }
    struct Variations: Decodable { let plural: [String: Localization]? }
    struct Unit: Decodable { let value: String }
    let strings: [String: Entry]
}

private let packageRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

private func catalog() throws -> Catalog {
    let url = packageRoot.appendingPathComponent("Sources/HeedGuardKit/Resources/Localizable.xcstrings")
    return try JSONDecoder().decode(Catalog.self, from: Data(contentsOf: url))
}

private func values(_ l: Catalog.Localization) -> [String] {
    if let u = l.stringUnit { return [u.value] }
    return (l.variations?.plural ?? [:]).values.flatMap(values)
}

@Test func everyStringInEnglishAndSpanish() throws {
    for (key, entry) in try catalog().strings {
        for lang in ["en", "es"] {
            let v = entry.localizations[lang].map(values) ?? []
            #expect(!v.isEmpty && v.allSatisfy { !$0.isEmpty }, "\(key) has no \(lang)")
        }
        if let plural = entry.localizations["es"]?.variations?.plural {
            #expect(plural["one"] != nil && plural["other"] != nil, "\(key) needs one and other")
        }
    }
}

/// Acronyms that are how a thing is named, not emphasis.
private let acronyms: Set<String> = ["MCP", "HTTP", "HTTPS", "SSH", "CISA", "CVE", "CVSS", "GHSA", "APT", "ESM", "UTF"]

@Test func noExclamationsAndProtectedOnlyWhenResolved() throws {
    for (key, entry) in try catalog().strings {
        for v in entry.localizations.values.flatMap(values) {
            #expect(!v.contains("!") && !v.contains("¡"), "\(key): \(v)")
            let lower = v.lowercased()
            if lower.contains("protegido") || lower.contains("protected") {
                #expect(key.hasPrefix("resolved."), "\(key): \(v)")
            }
            // No emphatic capitals: no word of three or more letters in
            // caps, but for acronyms that are names.
            let caps = v.matches(of: /\b\p{Lu}{3,}\b/).map { String($0.output) }.filter { !acronyms.contains($0) }
            #expect(caps.isEmpty || key == "app.name", "\(key): \(v)")
        }
    }
}

/// The engine's codes and their number of arguments (internal/reason).
func reasonCodes() -> [String: Int] {
    (try? JSONDecoder().decode([String: Int].self, from: contractFixture("reasons.json"))) ?? [:]
}

/// Those that say that something could be removed, but the ones that tell
/// what the shell's history says of it, which are not sent to Claude.
func unneededCodes() -> [String] {
    reasonCodes().keys.filter { ($0.hasPrefix("unneeded_") || $0 == "idle_repo") && !$0.hasPrefix("unneeded_formula_") }
}

/// Keys built at run time from engine values the panel knows.
private let dynamicKeys = ["level.urgent", "level.warning", "level.info", "level.not_verifiable"]
    + ["CRITICAL", "HIGH", "MODERATE", "LOW"].map { "severity.\($0)" }
    + ["requires_root", "no_source", "not_downloaded", "unsupported", "no_lockfile", "system_ruby", "unpinned", "not_attributable", "unreadable", "not_permitted", "cloud_only", "missing", "unknown_editor"].map { "nv.\($0)" }
    + ["upgraded", "removed", "config_fixed", "malicious_uninstalled"].map { "resolved.\($0)" }
    + postureRules.map { "posture.\($0)" }
    + reasonCodes().keys.map { "why.\($0)" }
    + unneededCodes().map { "claude.unused.\($0)" }
    + PanelText.checkReasons.map { "check.reason.\($0)" }
    + PanelText.explainedReasons.map { "explain.\($0)" }
    // The window "Activity": values the engine writes in the log.
    + ["mute", "accept_risk"].map { "activity.action.\($0)" }
    + ["created", "expired", "reopened", "revoked", "confirmed", "inherited"].map { "activity.change.\($0)" }
    + ["partial", "unreachable", "skipped"].map { "activity.status.\($0)" }
    + ActivityFilter.allCases.map { "activity.filter.\($0.rawValue)" }
    + ["folders", "servers", "frequency", "claude", "general"].map { "settings.section.\($0)" }
    + ServerError.allCases.filter { $0 != .other }.map { "server.error.\($0.rawValue)" }
    + ["desktop", "off"].map { "settings.target.\($0)" }
    + ["watched_folders", "servers", "test_data", "schedule.advisories_on_power", "schedule.advisories_on_battery",
       "schedule.scan", "schedule.watch", "send_to_claude.target", "checks.app_versions", "checks.all_cves", "checks.own_version", "checks.recent_days", "checks.shell_history", "schedule.phase1_agent"].map { "setting.\($0)" }

/// The posture rules, as the engine names them (agents.Rules).
let postureRules = ["A1", "A2", "A3", "A4", "C1", "C2", "C3", "C4", "C5", "C6", "C7", "M1", "M2", "H1", "H2", "K1", "K2", "S1", "S2", "S3", "S4", "S5", "S6", "S7"]

@Test func everyKeyTheCodeUsesExists() throws {
    let keys = Set(try catalog().strings.keys)
    var used = Set(dynamicKeys)
    let sources = packageRoot.appendingPathComponent("Sources")
    let files = FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)!
        .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
    #expect(!files.isEmpty)
    for file in files {
        let text = try String(contentsOf: file, encoding: .utf8)
        // l("key" …) in the kit, L("key") in the app.
        for m in text.matches(of: /\b[lL]\("([a-z_]+\.[A-Za-z_.]+)"/) { used.insert(String(m.1)) }
    }
    #expect(used.subtracting(keys).isEmpty, "missing: \(used.subtracting(keys).sorted())")
    #expect(keys.subtracting(used).isEmpty, "unused: \(keys.subtracting(used).sorted())")
}

@Test func spanishAndEnglishBundlesLoad() {
    #expect(L10n(language: "es")("action.quit") == "Salir")
    #expect(L10n(language: "en")("action.quit") == "Quit")
    #expect(L10n(language: "fr")("action.quit") == "Quit")
}

@Test func datesFollowTheLanguageOfTheStrings() {
    let es = Locale(identifier: "es_ES")
    #expect(L10n.locale(for: "es", current: es) == es)
    #expect(L10n.locale(for: "en", current: es).identifier == "en")
}
