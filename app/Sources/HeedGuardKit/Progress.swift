import Foundation

/// What a running scan, update or scheduled run is doing
/// (docs/file-formats.md). Each engine process writes progress/<pid>.json
/// and holds a lock on progress/<pid>.lock while it runs.
public struct EngineProgress: Decodable, Sendable, Equatable {
    public let pid: Int
    public let command: String
    public let phase: String
    public let source: String?
    public let done: Int?
    public let total: Int?
    public let startedAt: Date

    enum CodingKeys: String, CodingKey {
        case pid, command, phase, source, done, total
        case startedAt = "started_at"
    }

    public init(pid: Int, command: String, phase: String, source: String? = nil, done: Int? = nil, total: Int? = nil, startedAt: Date) {
        self.pid = pid
        self.command = command
        self.phase = phase
        self.source = source
        self.done = done
        self.total = total
        self.startedAt = startedAt
    }
}

extension EngineProgress {
    /// A scan shorter than this does not change the menu bar icon.
    static let longScan: TimeInterval = 10

    /// A scan that has been going on for a while. `run` counts only
    /// while it reads this Mac or the servers: the rest of the time it may
    /// be just updating the advisories.
    public func isLongScan(now: Date) -> Bool {
        let scans = command == "scan" || (command == "run" && ["inventory", "servers"].contains(phase))
        return scans && now.timeIntervalSince(startedAt) > Self.longScan
    }
}

extension Panel.Icon {
    /// What the menu bar shows: the state, or that a long scan is going on.
    /// A known urgent always wins.
    public func shown(longScan: Bool) -> Panel.Icon {
        longScan && self != .urgent ? .scanning : self
    }
}

extension EnginePaths {
    /// The runs going on now, oldest first. A file whose lock nobody holds
    /// is from a process that ended and is left out; so is one that cannot
    /// be read, which a later look reads whole (writes are atomic).
    public func running() -> [EngineProgress] {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: progress.path) else { return [] }
        var out: [EngineProgress] = []
        for name in names where name.hasSuffix(".json") && !name.hasPrefix(".") {
            let id = String(name.dropLast(5))
            guard id.wholeMatch(of: /[0-9]{1,10}/) != nil,
                  EngineLock.isHeld(at: progress.appendingPathComponent(id + ".lock")),
                  let p = try? readProgress(progress.appendingPathComponent(name))
            else { continue }
            out.append(p)
        }
        return out.sorted { $0.startedAt < $1.startedAt }
    }

    func readProgress(_ url: URL) throws -> EngineProgress {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard (attrs[.size] as? Int ?? 0) <= 64 << 10 else { throw CocoaError(.fileReadTooLarge) }
        let data = try Data(contentsOf: url)
        _ = try checkSchema(data, kind: .progress)
        return try engineDecoder().decode(EngineProgress.self, from: data)
    }
}

extension PanelText {
    /// The summary line while a run goes on: which part it is
    /// at. Nil while it is only starting, which says nothing worth saying.
    public func progress(_ p: EngineProgress) -> String? {
        switch p.phase {
        case "inventory":
            return l("progress.inventory")
        case "servers":
            guard let t = p.total, t > 0 else { return l("progress.servers_one") }
            return t == 1 ? l("progress.servers_one") : l("progress.servers", min(p.done ?? 0, t), t)
        case "advisories":
            // Without the source: "Downloading npm" reads as npm itself.
            return count(p).map { l("progress.advisories_count", $0) } ?? l("progress.advisories")
        case "match":
            return l("progress.match")
        default:
            return nil
        }
    }

    /// How far the current part is, for a row that already names the part.
    /// Nil when the engine gives no count.
    public func progressDetail(_ p: EngineProgress) -> String? {
        guard let c = count(p) else { return nil }
        switch p.phase {
        case "advisories":
            return p.source.flatMap { clean($0) }.map { l("progress.part_advisories", $0, c) } ?? c
        case "servers":
            return l("progress.part_servers", min(p.done ?? 0, p.total ?? 0), p.total ?? 0)
        default:
            return nil
        }
    }

    private func count(_ p: EngineProgress) -> String? {
        guard let t = p.total, t > 1 else { return nil }
        return l("progress.count", min((p.done ?? 0) + 1, t), t)
    }

    /// An advisory source name as the engine wrote it: short and printable.
    private func clean(_ s: String) -> String? {
        guard s.count <= 40, s.wholeMatch(of: /[A-Za-z0-9 ._:+-]+/) != nil else { return nil }
        return s
    }
}
