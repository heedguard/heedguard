import Foundation
import Testing
@testable import HeedGuardKit

private func tempDir() throws -> URL {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("hg-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: u, withIntermediateDirectories: true)
    return u
}

@Test func noFindingsFileMeansNoScanYet() throws {
    let paths = EnginePaths(support: try tempDir())
    #expect(try paths.readFindings() == nil)
    try contractFixture("findings-v1.json").write(to: paths.findings)
    #expect(try paths.readFindings()?.findings.count == 6)
    try Data("{".utf8).write(to: paths.findings)
    #expect(throws: (any Error).self) { try paths.readFindings() }
}

@Test func theLockIsHeldOnlyWhileAWriterHasIt() throws {
    let paths = EnginePaths(support: try tempDir())
    // No lock file: nothing runs, and probing does not create it.
    #expect(!EngineLock.isHeld(at: paths.lock))
    #expect(!FileManager.default.fileExists(atPath: paths.lock.path))

    FileManager.default.createFile(atPath: paths.lock.path, contents: nil)
    #expect(!EngineLock.isHeld(at: paths.lock))
    // A writer: flock(LOCK_EX) on its own open file, as the engine does.
    let fd = open(paths.lock.path, O_RDWR)
    #expect(fd >= 0)
    defer { close(fd) }
    #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
    #expect(EngineLock.isHeld(at: paths.lock))
    flock(fd, LOCK_UN)
    #expect(!EngineLock.isHeld(at: paths.lock))
    // Probing left no lock behind: a writer still gets it at once.
    #expect(flock(fd, LOCK_EX | LOCK_NB) == 0)
}

@Test func runnerPassesArgumentsWithoutAShell() async {
    let inv = Invocation(executable: URL(fileURLWithPath: "/usr/bin/printf"), arguments: ["%s|%s", "$(echo no)", "a b"])
    let r = await Runner.run(inv)
    #expect(r.ok)
    #expect(r.stdout == "$(echo no)|a b")
}

@Test func runnerReportsTheEnginesMessage() async {
    let inv = Invocation(executable: URL(fileURLWithPath: "/bin/sh"),
                         arguments: ["-c", "echo 'heedguard mute: F-X is resolved' >&2; exit 3"])
    let r = await Runner.run(inv)
    #expect(r.status == 3)
    #expect(r.message == "F-X is resolved")
    let missing = await Runner.run(Invocation(executable: URL(fileURLWithPath: "/nonexistent/heedguard"), arguments: []))
    #expect(!missing.ok)
}

@Test func outsideABundleTheEngineIsTheCLI() throws {
    let dir = try tempDir()
    let cli = dir.appendingPathComponent("heedguard")
    FileManager.default.createFile(atPath: cli.path, contents: Data("#!/bin/sh\n".utf8), attributes: [.posixPermissions: 0o755])
    // The test runner is not an .app: it falls back.
    #expect(Engine.locate(bundle: .main, fallbacks: ["/nonexistent", cli.path])?.executable == cli)
    #expect(Engine.locate(bundle: .main, fallbacks: ["/nonexistent"]) == nil)
}
