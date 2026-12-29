import Foundation

/// Where the engine keeps its files (docs/file-formats.md). The
/// app only reads them; every change goes through the engine.
public struct EnginePaths: Sendable, Equatable {
    public let support: URL

    public init(support: URL) { self.support = support }

    /// ~/Library/Application Support/HeedGuard of the user.
    public static var user: EnginePaths {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return EnginePaths(support: home.appendingPathComponent("Library/Application Support/HeedGuard", isDirectory: true))
    }

    public var findings: URL { support.appendingPathComponent("findings.json") }
    public var lock: URL { support.appendingPathComponent("lock") }
    /// One file per running scan, update or scheduled run.
    public var progress: URL { support.appendingPathComponent("progress") }

    /// findings.json, or nil when there is none yet. A file that is there
    /// but cannot be read is an error, not "no scan yet".
    public func readFindings() throws -> FindingsDocument? {
        let data: Data
        do {
            data = try Data(contentsOf: findings)
        } catch let e as CocoaError where e.code == .fileReadNoSuchFile {
            return nil
        }
        return try HeedGuardKit.readFindings(data)
    }
}

/// The engine's write lock (docs/file-formats.md): every writer holds it
/// with flock(LOCK_EX). Readers never take it.
public enum EngineLock {
    /// Whether a writer holds it now: a scheduled scan, the CLI or "Scan
    /// now". Probing takes a shared lock without waiting and drops it at
    /// once, so a writer that starts meanwhile waits a few microseconds at
    /// most. It never creates the file.
    public static func isHeld(at url: URL) -> Bool {
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        if flock(fd, LOCK_SH | LOCK_NB) == 0 {
            flock(fd, LOCK_UN)
            return false
        }
        return errno == EWOULDBLOCK
    }
}

/// What a run of the engine left.
public struct RunResult: Sendable, Equatable {
    public let status: Int32
    public let stdout: String
    public let stderr: String

    public var ok: Bool { status == 0 }

    /// The engine's own message for a failure: its last stderr line,
    /// without the "heedguard <command>:" prefix.
    public var message: String {
        let last = stderr.split(separator: "\n").last.map(String.init) ?? ""
        if let r = last.range(of: #"^heedguard [a-z-]+: "#, options: .regularExpression) {
            return String(last[r.upperBound...])
        }
        return last
    }
}

public enum Runner {
    /// Largest output kept of a run; the rest is dropped.
    static let outputMax = 1 << 20

    /// Runs an invocation as a list of arguments, never through a shell,
    /// with no standard input.
    public static func run(_ inv: Invocation) async -> RunResult {
        await withCheckedContinuation { cont in
            let p = Process()
            p.executableURL = inv.executable
            p.arguments = inv.arguments
            p.standardInput = FileHandle.nullDevice
            let out = Pipe(), err = Pipe()
            p.standardOutput = out
            p.standardError = err
            // Read both pipes while it runs, so a full pipe never stalls it.
            let group = DispatchGroup()
            let outBox = Box(), errBox = Box()
            for (pipe, box) in [(out, outBox), (err, errBox)] {
                group.enter()
                DispatchQueue.global().async {
                    box.data = pipe.fileHandleForReading.readDataToEndOfFile().prefix(outputMax)
                    group.leave()
                }
            }
            p.terminationHandler = { proc in
                group.notify(queue: .global()) {
                    cont.resume(returning: RunResult(status: proc.terminationStatus,
                                                     stdout: String(decoding: outBox.data, as: UTF8.self),
                                                     stderr: String(decoding: errBox.data, as: UTF8.self)))
                }
            }
            do {
                try p.run()
            } catch {
                for h in [out.fileHandleForWriting, err.fileHandleForWriting] { try? h.close() }
                cont.resume(returning: RunResult(status: -1, stdout: "", stderr: error.localizedDescription))
            }
        }
    }
}

extension Runner {
    /// Runs an invocation with this environment and both outputs in `log`,
    /// which it replaces. Unlike a pipe, the file lets the run go on if
    /// the app quits.
    public static func run(_ inv: Invocation, environment: [String: String], log: URL) async -> (status: Int32, output: String) {
        await withCheckedContinuation { cont in
            let fm = FileManager.default
            let p = Process()
            p.executableURL = inv.executable
            p.arguments = inv.arguments
            p.environment = environment
            p.currentDirectoryURL = URL(fileURLWithPath: "/")
            p.standardInput = FileHandle.nullDevice
            do {
                try fm.createDirectory(at: log.deletingLastPathComponent(), withIntermediateDirectories: true)
                try Data().write(to: log, options: .atomic)
                let h = try FileHandle(forWritingTo: log)
                p.standardOutput = h
                p.standardError = h
                p.terminationHandler = { proc in
                    try? h.close()
                    let data = (try? Data(contentsOf: log)) ?? Data()
                    cont.resume(returning: (proc.terminationStatus, String(decoding: data.suffix(outputMax), as: UTF8.self)))
                }
                try p.run()
            } catch {
                cont.resume(returning: (-1, error.localizedDescription))
            }
        }
    }
}

/// One pipe's output: written by its reader, read after the group is done.
private final class Box: @unchecked Sendable {
    var data = Data()
}
