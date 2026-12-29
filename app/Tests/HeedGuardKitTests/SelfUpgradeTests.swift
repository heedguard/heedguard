import Foundation
import Testing
@testable import HeedGuardKit

private let fixed = "brew upgrade --cask 'heedguard/tap/heedguard'"
private let app = URL(fileURLWithPath: "/Applications/HeedGuard.app")

private func release(_ command: String?) throws -> NewRelease {
    let doc = try variant { doc in
        var at: [String: Any] = ["machine": "local", "path": "/Applications/HeedGuard.app", "installed": "0.1.0", "latest": "0.2.0"]
        at["command"] = command.map { ["text": $0, "template": "brew-upgrade-cask"] }
        var f = (doc["findings"] as! [[String: Any]])[0]
        f["id"] = "F-0WNVERS10N"; f["check"] = "outdated:heedguard"; f["level"] = "info"; f["state"] = "open"
        f["locations"] = [at]
        doc["findings"] = [f]
    }
    return try #require(doc.findings.first.flatMap(NewRelease.init))
}

@Test func upgradeRunsOneFixedCommand() throws {
    let inv = try #require(SelfUpgrade.invocation(try release(fixed), app: app, brew: ["/nowhere/brew", "/bin/ls"]))
    #expect(inv.executable.path == "/bin/ls")
    #expect(inv.arguments == ["upgrade", "--cask", "heedguard/tap/heedguard"])
    #expect(SelfUpgrade.brewPaths.allSatisfy { $0.hasPrefix("/") })
}

@Test func upgradeOnlyWhereTheCaskInstalledIt() throws {
    let brew = ["/bin/ls"]
    #expect(SelfUpgrade.invocation(try release(nil), app: app, brew: brew) == nil)
    #expect(SelfUpgrade.invocation(try release(fixed + "; id"), app: app, brew: brew) == nil)
    #expect(SelfUpgrade.invocation(try release(fixed), app: URL(fileURLWithPath: "/tmp/debug"), brew: brew) == nil)
    #expect(SelfUpgrade.invocation(try release(fixed), app: app, brew: ["/nowhere/brew"]) == nil)
}

@Test func homebrewGetsAShortEnvironment() {
    let env = SelfUpgrade.environment(["HOME": "/Users/a", "PATH": "/tmp/evil", "SUDO_ASKPASS": "/tmp/ask",
                                       "HOMEBREW_BREW_GIT_REMOTE": "x", "https_proxy": "http://p:1"])
    #expect(env["HOME"] == "/Users/a" && env["https_proxy"] == "http://p:1")
    #expect(env["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin")
    #expect(env["SUDO_ASKPASS"] == nil && env["HOMEBREW_BREW_GIT_REMOTE"] == nil)
}

@Test func theInstalledVersionDecides() {
    func f(_ status: Int32, _ after: String?, _ out: String = "") -> SelfUpgrade.Failure? {
        SelfUpgrade.failure(status: status, output: out, before: "0.1.0 1", after: after)
    }
    #expect(f(0, "0.2.0 2") == nil)
    #expect(f(1, "0.2.0 2", "Error: cleanup") == nil)
    #expect(f(0, "0.1.0 1") == .unchanged)
    #expect(f(1, "0.1.0 1", "==> Fetching\nError: no network\n") == .homebrew("no network"))
    // The app is gone: Homebrew could not put the old one back.
    #expect(f(1, nil, "") == .homebrew(""))
}

@Test func homebrewsLastErrorIsPlainText() {
    #expect(SelfUpgrade.message("\u{1B}[31mError:\u{1B}[0m one\nError: two\u{07}\nmore\n") == "two")
    #expect(SelfUpgrade.message("==> A\nlast line\n\n") == "last line")
    #expect(SelfUpgrade.message("") == "")
    #expect(SelfUpgrade.message("Error: " + String(repeating: "x", count: 900)).count == SelfUpgrade.messageMax + 1)
}

@Test func installedVersionComesFromTheDisk() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".app")
    defer { try? FileManager.default.removeItem(at: dir) }
    #expect(SelfUpgrade.installed(dir) == nil)
    try FileManager.default.createDirectory(at: dir.appendingPathComponent("Contents"), withIntermediateDirectories: true)
    for (v, build) in [("0.2.0-beta.5", "1082"), ("0.2.0-beta.6", "1090")] {
        let info = ["HeedGuardVersion": v, "CFBundleShortVersionString": "0.2.0", "CFBundleVersion": build]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: dir.appendingPathComponent("Contents/Info.plist"))
        #expect(SelfUpgrade.installed(dir) == "\(v) \(build)")
    }
}

@Test func theCardSaysHowTheUpgradeGoes() throws {
    let r = try release(fixed), es = PanelText(L10n(language: "es"))
    #expect(es.upgrade(r, .idle).title == "HeedGuard 0.2.0 disponible")
    #expect(es.upgrade(r, .running).title == "Actualizando a HeedGuard 0.2.0…")
    #expect(es.upgrade(r, .failed(version: "0.2.0", .homebrew("no network"))).detail?.contains("no network") == true)
    #expect(es.upgrade(r, .failed(version: "0.2.0", .homebrew(""))).detail?.isEmpty == false)
    #expect(SelfUpgrade.offered(.idle, r) && SelfUpgrade.offered(.failed(version: "0.2.0", .unchanged), r))
    #expect(!SelfUpgrade.offered(.running, r) && !SelfUpgrade.offered(.failed(version: "0.2.0", .notReopened), r))
    // An older release's failure says nothing about this one.
    #expect(es.upgrade(r, .failed(version: "0.1.9", .unchanged)).detail == nil)
}
