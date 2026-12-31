import Foundation
import Testing
@testable import HeedGuardKit

// The window "Settings".

@Test func readsTheContractConfig() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let paths = EnginePaths(support: dir)
    #expect(try paths.readConfig() == .defaults)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try contractFixture("config-v1.json").write(to: paths.config)
    let v1 = try paths.readConfig()
    #expect(v1.watchedFolders == [.init(path: "/Users/ana/code", exclude: ["fixtures"])] && v1.excludedFolders.isEmpty && v1.watch)
    try contractFixture("config-v2.json").write(to: paths.config)
    let c = try paths.readConfig()
    #expect(c.watchedFolders == [.init(path: "/Volumes/Datos/code", exclude: ["fixtures"])])
    #expect(c.excludedFolders == ["/Users/ana/Downloads/datasets"])
    #expect(c.servers.map(\.alias) == ["web-01", "staging-02"])
    #expect(c.schedule.scan == "24h" && c.sendToClaude.target == "desktop" && !c.triage.enabled && c.appVersions && c.allCVEs && c.ownVersion && c.watch && c.recentDays == 7 && c.shellHistory == true)
    // Without the key, the user has not been told of it yet.
    #expect(EngineConfig.defaults.shellHistory == nil)
    #expect(EngineConfig.defaults.recentDays == 7)
}

@Test func refusesAConfigOfAnotherKind() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let paths = EnginePaths(support: dir)
    try contractFixture("state-v1.json").write(to: paths.config)
    #expect(throws: SchemaError.self) { try paths.readConfig() }
}

@Test func goDurationsAsTheEngineWritesThem() {
    #expect(goDuration("2h") == 7200)
    #expect(goDuration("1h30m0s") == 5400)
    #expect(goDuration("45m") == 2700)
    #expect(goDuration("") == nil)
    #expect(goDuration("2") == nil)
    #expect(goDuration("2d") == nil)
}

@Test func frequencyKeepsAValueSetFromTheTerminal() {
    #expect(Frequency.options(Frequency.advisoriesOnPower, current: "2h0m0s") == [3600, 7200, 21600])
    #expect(Frequency.options(Frequency.advisoriesOnPower, current: "1h30m0s") == [3600, 5400, 7200, 21600])
    #expect(Frequency.value(7200) == "2h" && Frequency.value(5400) == "90m")
    #expect(es.every(7200) == "cada 2 h")
    #expect(en.every(86400).hasPrefix("every 1"))
}

@Test func recentDaysKeepAValueSetFromTheTerminal() throws {
    #expect(Frequency.recentOptions(current: 7) == [0, 3, 7, 14])
    #expect(Frequency.recentOptions(current: 5) == [0, 3, 5, 7, 14])
    #expect(es.recentDays(0) == "no señalar" && es.recentDays(1) == "señalar durante 1 día" && en.recentDays(7) == "point out for 7 days")
    let engine = Engine(executable: URL(fileURLWithPath: "/Applications/HeedGuard.app/Contents/MacOS/heedguard"))
    #expect(try engine.setConfig(.recentDays, "0").arguments == ["config", "set", "checks.recent_days", "0"])
}

@Test func excludeInvocations() throws {
    let engine = Engine(executable: URL(fileURLWithPath: "/Applications/HeedGuard.app/Contents/MacOS/heedguard"))
    #expect(try engine.addExcluded("/Users/ana/Downloads/big").arguments == ["config", "add-exclude", "/Users/ana/Downloads/big"])
    #expect(try engine.removeExcluded("/Users/ana/Downloads/big").arguments == ["config", "remove-exclude", "/Users/ana/Downloads/big"])
    #expect(throws: InvocationError.self) { try engine.addExcluded("relative") }
}
