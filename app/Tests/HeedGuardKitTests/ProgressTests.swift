import Foundation
import Testing
@testable import HeedGuardKit

// What a running scan, update or scheduled run is doing.

private func progressDir() throws -> (EnginePaths, URL) {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let paths = EnginePaths(support: dir)
    try FileManager.default.createDirectory(at: paths.progress, withIntermediateDirectories: true)
    return (paths, paths.progress)
}

/// Holds an exclusive flock on path, as a running engine does.
private final class Held {
    let fd: Int32
    init(_ url: URL) {
        fd = open(url.path, O_RDWR | O_CREAT, 0o600)
        flock(fd, LOCK_EX | LOCK_NB)
    }
    deinit { close(fd) }
}

@Test func readsTheRunsWhoseLockIsHeld() throws {
    let (paths, dir) = try progressDir()
    #expect(EnginePaths(support: dir.appendingPathComponent("none")).running().isEmpty)
    try contractFixture("progress-v1.json").write(to: dir.appendingPathComponent("4242.json"))
    // No lock held: a process that died. It is not shown.
    try Data().write(to: dir.appendingPathComponent("4242.lock"))
    #expect(paths.running().isEmpty)
    let held = Held(dir.appendingPathComponent("4242.lock"))
    let runs = paths.running()
    #expect(runs.count == 1)
    #expect(runs.first?.command == "scan" && runs.first?.phase == "servers" && runs.first?.done == 1 && runs.first?.total == 2)
    // A file that is not a run's, or not readable, is left out.
    try Data("{".utf8).write(to: dir.appendingPathComponent("77.json"))
    let other = Held(dir.appendingPathComponent("77.lock"))
    try Data("{}".utf8).write(to: dir.appendingPathComponent("x.json"))
    #expect(paths.running().map(\.pid) == [4242])
    _ = (held, other)
}

@Test func progressSaysWhichPart() {
    let at = Date()
    let en = PanelText(L10n(language: "en"))
    #expect(en.progress(EngineProgress(pid: 1, command: "scan", phase: "starting", startedAt: at)) == nil)
    #expect(en.progress(EngineProgress(pid: 1, command: "scan", phase: "inventory", startedAt: at)) == "Reading packages…")
    #expect(en.progress(EngineProgress(pid: 1, command: "scan", phase: "servers", done: 1, total: 3, startedAt: at)) == "Reading servers: 1 of 3 done…")
    #expect(en.progress(EngineProgress(pid: 1, command: "scan", phase: "servers", done: 0, total: 1, startedAt: at)) == "Reading the server…")
    #expect(en.progress(EngineProgress(pid: 1, command: "update", phase: "advisories", source: "npm", done: 1, total: 4, startedAt: at)) == "Updating database (2 of 4)…")
    #expect(en.progress(EngineProgress(pid: 1, command: "update", phase: "advisories", startedAt: at)) == "Updating database…")
    #expect(en.progress(EngineProgress(pid: 1, command: "run", phase: "match", startedAt: at)) == "Matching against the advisories…")
    #expect(en.progress(EngineProgress(pid: 1, command: "run", phase: "something new", startedAt: at)) == nil)
}

@Test func onlyALongScanChangesTheIcon() {
    let at = Date()
    let long = { (command: String, phase: String, seconds: TimeInterval) in
        EngineProgress(pid: 1, command: command, phase: phase, startedAt: at).isLongScan(now: at.addingTimeInterval(seconds))
    }
    #expect(!long("scan", "inventory", 9))
    #expect(long("scan", "inventory", 11) && long("scan", "match", 60))
    #expect(long("run", "inventory", 11) && long("run", "servers", 11))
    // Updating the advisories is not a scan.
    #expect(!long("run", "advisories", 60) && !long("run", "match", 60) && !long("update", "advisories", 60))

    for icon in [Panel.Icon.clear, .warning, .stale] {
        #expect(icon.shown(longScan: true) == .scanning)
        #expect(icon.shown(longScan: false) == icon)
    }
    #expect(Panel.Icon.urgent.shown(longScan: true) == .urgent)
}

@Test func progressDetailIsOnlyTheCount() {
    let es = PanelText(L10n(language: "es"))
    let detail = { (phase: String, source: String?, done: Int?, total: Int?) in
        es.progressDetail(EngineProgress(pid: 1, command: "scan", phase: phase, source: source, done: done, total: total, startedAt: Date()))
    }
    #expect(detail("advisories", "npm", 1, 12) == "npm, 2 de 12")
    #expect(detail("advisories", "bad\u{202E}name", 1, 12) == "2 de 12")
    #expect(detail("servers", nil, 1, 3) == "1 de 3 servidores leídos")
    #expect(detail("servers", nil, 0, 1) == nil)
    #expect(detail("inventory", nil, nil, nil) == nil && detail("match", nil, 0, 0) == nil)
}
