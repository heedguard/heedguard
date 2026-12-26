import Foundation
import Testing
@testable import HeedGuardKit


@Test func tildePaths() {
    #expect(tildePath("/Users/a/code", home: "/Users/a") == "~/code")
    #expect(tildePath("/Users/a", home: "/Users/a/") == "~")
    #expect(tildePath("/Users/ab/code", home: "/Users/a") == "/Users/ab/code")
    #expect(tildePath("/Volumes/x", home: "/Users/a") == "/Volumes/x")
}

@Test func uninstallDeletesOnlyHeedGuardFolders() {
    let home = URL(fileURLWithPath: "/Users/a")
    #expect(HeedGuardData.folders(home: home).map(\.path) == [
        "/Users/a/Library/Application Support/HeedGuard",
        "/Users/a/Library/Caches/HeedGuard",
        "/Users/a/Library/Logs/HeedGuard",
    ])
}

@Test func scheduleUninstallInvocation() {
    let e = Engine(executable: URL(fileURLWithPath: "/x/heedguard"))
    #expect(e.scheduleUninstall().arguments == ["schedule", "uninstall"])
}

@Test func theFirstScanGoesThroughItsParts() {
    var s = FirstScan()
    let states = { (s: FirstScan) in FirstScan.Part.allCases.map { s.state($0) } }
    let see = { (s: inout FirstScan, command: String, phase: String) in
        s.see(EngineProgress(pid: 1, command: command, phase: phase, startedAt: Date()))
    }
    #expect(states(s) == [.pending, .pending, .pending])
    see(&s, "update", "starting")
    #expect(states(s) == [.pending, .pending, .pending])
    see(&s, "update", "advisories")
    #expect(states(s) == [.running, .pending, .pending])
    // The update matches the saved inventory again: not the scan's match.
    see(&s, "update", "match")
    #expect(states(s) == [.running, .pending, .pending])
    see(&s, "scan", "inventory")
    see(&s, "scan", "servers")
    #expect(states(s) == [.done, .running, .pending])
    see(&s, "scan", "match")
    #expect(states(s) == [.done, .done, .running])
    see(&s, "update", "advisories")
    #expect(states(s) == [.done, .done, .running])
}
