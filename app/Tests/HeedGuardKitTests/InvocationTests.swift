import Foundation
import Testing
@testable import HeedGuardKit

private let engine = Engine(executable: URL(fileURLWithPath: "/Applications/HeedGuard.app/Contents/MacOS/heedguard"))
private let day = DateComponents(year: 2027, month: 1, day: 8)

@Test func scanAndUpdate() throws {
    #expect(engine.scan().arguments == ["scan"])
    #expect(try engine.recheck(findings: ["F-7KQ2M9X4BD", "F-9ZC1WE5YPA"]).arguments
            == ["scan", "--quiet", "--finding", "F-7KQ2M9X4BD", "--finding", "F-9ZC1WE5YPA"])
    #expect(throws: InvocationError.badID("--quiet")) { try engine.recheck(findings: ["--quiet"]) }
    #expect(engine.update().arguments == ["update"])
    #expect(engine.scheduleRetire().arguments == ["schedule", "retire"])
    #expect(try engine.confirm(decision: "D-01JF3K9QZX").arguments == ["mute", "--confirm", "D-01JF3K9QZX"])
    #expect(throws: InvocationError.self) { try engine.confirm(decision: "--revoke") }
    #expect(try engine.logSentToClaude(findings: ["F-7KQ2M9X4BD"], to: "cli").arguments == ["log", "sent-to-claude", "F-7KQ2M9X4BD", "cli"])
    #expect(try engine.logSentToClaude(findings: ["F-7KQ2M9X4BD", "F-9ZC1WE5YPA"], to: "desktop").arguments == ["log", "sent-to-claude", "F-7KQ2M9X4BD", "F-9ZC1WE5YPA", "desktop"])
    #expect(throws: InvocationError.self) { try engine.logSentToClaude(findings: ["F-7KQ2M9X4BD"], to: "browser") }
    #expect(throws: InvocationError.self) { try engine.logSentToClaude(findings: ["F-$(id)"], to: "cli") }
    #expect(engine.version().arguments == ["version"])
    #expect(engine.scan().executable.path == "/Applications/HeedGuard.app/Contents/MacOS/heedguard")
}

@Test func muteBuildsArgumentsNotAShellLine() throws {
    let reason = "waiting for node-gyp; see $(rm -rf ~) && `x`"
    #expect(try engine.mute(finding: "F-6PB3XD8VWE", until: day, reason: reason).arguments
        == ["mute", "F-6PB3XD8VWE", "--reason", reason, "--until", "2027-01-08"])
    #expect(try engine.acceptRisk(finding: "F-6PB3XD8VWE", reason: " dev only ").arguments
        == ["mute", "F-6PB3XD8VWE", "--reason", "dev only", "--accept-risk"])
    #expect(try engine.muteRepo(path: "/Users/ana/code/old landing", until: day, reason: "archived").arguments
        == ["mute", "--repo", "/Users/ana/code/old landing", "--reason", "archived", "--until", "2027-01-08"])
    #expect(try engine.revoke(decision: "D-5W2N8C3JQR").arguments == ["mute", "--revoke", "D-5W2N8C3JQR"])
}

@Test func refusesWhatTheEngineWouldRefuse() {
    #expect(throws: InvocationError.badID("--revoke")) { try engine.mute(finding: "--revoke", until: day, reason: "x") }
    #expect(throws: InvocationError.badID("F-7KQ2")) { try engine.mute(finding: "F-7KQ2", until: day, reason: "x") }
    #expect(throws: InvocationError.badID("F-7KQ2M9X4BU")) { try engine.acceptRisk(finding: "F-7KQ2M9X4BU", reason: "x") }
    #expect(throws: InvocationError.emptyReason) { try engine.acceptRisk(finding: "F-6PB3XD8VWE", reason: " \n") }
    #expect(throws: InvocationError.reasonTooLong(501)) {
        try engine.acceptRisk(finding: "F-6PB3XD8VWE", reason: String(repeating: "a", count: 501))
    }
    #expect(throws: InvocationError.badDate) {
        try engine.mute(finding: "F-6PB3XD8VWE", until: DateComponents(year: 2027, month: 13, day: 1), reason: "x")
    }
    #expect(throws: InvocationError.badPath("code")) { try engine.addFolder("code") }
    #expect(throws: InvocationError.badPath("/a\nb")) { try engine.removeFolder("/a\nb") }
    #expect(throws: InvocationError.badPath("a,b")) { try engine.addFolder("/x", exclude: ["a,b"]) }
    #expect(throws: InvocationError.badID("D-1")) { try engine.revoke(decision: "D-1") }
}

/// Without the cask's link, a line for the terminal has the whole path of
/// the engine; another engine's link does not count.
@Test func terminalLinesCallThisEngine() throws {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent("heedguard-\(UUID().uuidString)/It's here")
    defer { try? fm.removeItem(at: dir.deletingLastPathComponent()) }
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    let mine = dir.appendingPathComponent("heedguard"), other = dir.appendingPathComponent("other")
    for f in [mine, other] { try Data().write(to: f) }
    let link = dir.appendingPathComponent("link"), stray = dir.appendingPathComponent("stray")
    try fm.createSymbolicLink(at: link, withDestinationURL: mine)
    try fm.createSymbolicLink(at: stray, withDestinationURL: other)
    let e = Engine(executable: mine)
    #expect(e.terminalName(links: ["/nonexistent", link.path]) == "heedguard")
    let full = "'" + mine.path.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
    #expect(e.terminalName(links: [stray.path]) == full)
    #expect(e.terminalName(links: []) == full)
}

@Test func configInvocations() throws {
    #expect(try engine.addFolder("/Users/ana/code", exclude: ["fixtures", "tmp"]).arguments
        == ["config", "add-folder", "/Users/ana/code", "--exclude", "fixtures,tmp"])
    #expect(try engine.addFolder("/Users/ana/code").arguments == ["config", "add-folder", "/Users/ana/code"])
    #expect(try engine.removeFolder("/Users/ana/code").arguments == ["config", "remove-folder", "/Users/ana/code"])
    #expect(try engine.addServer("web-01", deployPaths: ["/srv/www", "/srv/api"]).arguments
        == ["config", "add-server", "web-01", "--deploy-path", "/srv/www,/srv/api"])
    #expect(try engine.addServer("pass", allowPrompts: true).arguments == ["config", "add-server", "pass", "--allow-prompts"])
    #expect(try engine.removeServer("web-01").arguments == ["config", "remove-server", "web-01"])
    #expect(throws: InvocationError.badAlias("-oProxyCommand=x")) { try engine.addServer("-oProxyCommand=x") }
    #expect(try engine.removeServer("ana@web:2222").arguments == ["config", "remove-server", "ana@web:2222"])
    #expect(throws: InvocationError.badPath("srv")) { try engine.addServer("web", deployPaths: ["srv"]) }
    #expect(try engine.setConfig(.scan, "24h").arguments == ["config", "set", "schedule.scan", "24h"])
    #expect(try engine.setConfig(.appVersions, "false").arguments == ["config", "set", "checks.app_versions", "false"])
    #expect(try engine.setConfig(.shellHistory, "false").arguments == ["config", "set", "checks.shell_history", "false"])
    #expect(try engine.setConfig(.ownVersion, "false").arguments == ["config", "set", "checks.own_version", "false"])
    #expect(try engine.setConfig(.watch, "false").arguments == ["config", "set", "schedule.watch", "false"])
    #expect(try engine.setConfig(.allCVEs, "false").arguments == ["config", "set", "checks.all_cves", "false"])
}

@Test func bundledEngineIsInContentsMacOS() {
    let app = Bundle(url: URL(fileURLWithPath: "/Applications/HeedGuard.app")) ?? .main
    #expect(Engine.bundled(in: app).executable.path.hasSuffix("/Contents/MacOS/heedguard"))
}
