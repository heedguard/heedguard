import Foundation

/// A line of the activity log (docs/file-formats.md, "Activity log"): the
/// fields the window "Activity" shows. Unknown fields are ignored; a line of
/// a version this build does not read is left out and counted.
public struct ActivityLine: Decodable, Sendable, Equatable {
    public let at: Date
    public let run: String
    public let type: String

    // scan
    public let machines: [Machine]?
    public let durationMS: Int?
    public let changes: Changes?
    // update
    public let sources: [Source]?
    // match
    public let newAdvisories: Int?
    public let notInstalled: [String: Int]?
    public let versionNotAffected: [NotAffected]?
    public let muted: Int?
    public let affecting: Int?
    // resolution, identity, decision
    public let finding: String?
    public let resolution: String?
    public let detail: String?
    public let detailReasons: [FindingsDocument.Reason]?
    public let decision: Decision?
    public let change: String?
    /// Who made the change; absent when the engine did by itself.
    public let origin: Origin?
    // config
    public let key: String?
    // error
    public let source: String?
    public let check: String?
    public let message: String?

    public struct Origin: Decodable, Sendable, Equatable {
        public let via: String
    }

    public struct Machine: Decodable, Sendable, Equatable {
        public let id: String
        public let packages: Int
        public let status: String
        public let error: String?
    }

    public struct Changes: Decodable, Sendable, Equatable {
        public let installed, updated, removed: Change
    }

    public struct Change: Decodable, Sendable, Equatable {
        public let count: Int
        public let first: [String]?
    }

    public struct Source: Decodable, Sendable, Equatable {
        public let name: String
        public let mode: String
        public let recordsChanged: Int?
        public let error: String?

        enum CodingKeys: String, CodingKey {
            case name, mode, error
            case recordsChanged = "records_changed"
        }
    }

    public struct NotAffected: Decodable, Sendable, Equatable {
        public let advisory, package, version, affected: String
    }

    public struct Decision: Decodable, Sendable, Equatable {
        public let id: String
        public let action: String
        public let target: Target?

        public struct Target: Decodable, Sendable, Equatable {
            public let finding: String?
            public let repo: String?
        }
    }

    enum CodingKeys: String, CodingKey {
        case at, run, type, machines, changes, sources, muted, affecting, finding, resolution, detail
        case decision, change, origin, key, source, check, message
        case durationMS = "duration_ms", newAdvisories = "new_advisories", notInstalled = "not_installed"
        case versionNotAffected = "version_not_affected", detailReasons = "detail_reasons"
    }
}

/// The lines of one run, in the order they were written.
public struct ActivityRun: Sendable, Identifiable, Equatable {
    public let id: String
    public let at: Date
    public let lines: [ActivityLine]

    public enum Kind: Sendable { case scan, changes, advisories, decision, settings, other }

    /// What ran: a scan wins over an update (a scheduled run that did both
    /// is a scan with the new advisories in it), and so does reading only
    /// what changed.
    public var kind: Kind {
        let types = Set(lines.map(\.type))
        if types.contains("scan") { return .scan }
        if types.contains("reread") { return .changes }
        if types.contains("update") || types.contains("match") { return .advisories }
        if types.contains("decision") { return .decision }
        if types.contains("config") { return .settings }
        return .other
    }

    func all(_ type: String) -> [ActivityLine] { lines.filter { $0.type == type } }

    public var scan: ActivityLine? { all("scan").first }
    /// What changed in the inventory: a scan's, or that of reading some paths again.
    var changes: ActivityLine.Changes? { (scan ?? all("reread").first)?.changes }
    public var match: ActivityLine? { all("match").first }

    /// Advisories that affect you, from the match.
    public var affecting: Int { all("match").reduce(0) { $0 + ($1.affecting ?? 0) } }

    /// Errors of any kind: error lines, a machine that was not read in full
    /// and a source that failed or was rejected.
    public var errors: [String] {
        var out: [String] = []
        let reported = Set(all("error").compactMap(\.source))
        for m in scan?.machines ?? [] where m.status != "ok" && !reported.contains(m.id) {
            out.append(m.error.map { "\(m.id): \($0)" } ?? "\(m.id): \(m.status)")
        }
        for s in all("update").flatMap({ $0.sources ?? [] }) where s.mode == "rejected" || s.mode == "error" {
            out.append(s.error.map { "\(s.name): \($0)" } ?? "\(s.name): \(s.mode)")
        }
        for e in all("error") {
            let what = [e.source, e.check].compactMap { $0 }.joined(separator: " · ")
            out.append(what.isEmpty ? (e.message ?? "") : "\(what): \(e.message ?? "")")
        }
        return out
    }
}

/// Which runs the window shows.
public enum ActivityFilter: String, CaseIterable, Sendable {
    case all, withFindings, withErrors

    public func keeps(_ r: ActivityRun) -> Bool {
        switch self {
        case .all: true
        case .withFindings: r.affecting > 0 || !r.all("resolution").isEmpty
        case .withErrors: !r.errors.isEmpty
        }
    }
}

/// The activity log as read: runs newest first, and how many lines were
/// left out because this build does not read them.
public struct ActivityLog: Sendable, Equatable {
    public let runs: [ActivityRun]
    public let skipped: Int

    public static let empty = ActivityLog(runs: [], skipped: 0)

    /// How far back the window reads, the retention of the log.
    public static let days = 90
    /// A day's file larger than this is left out, not read whole.
    static let fileMaxBytes = 32 << 20

    /// Reads `activity/YYYY-MM-DD.jsonl` from `since` on.
    public static func read(_ paths: EnginePaths, since: Date) -> ActivityLog {
        let dir = paths.activity
        let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        let first = f.string(from: since)
        var lines: [ActivityLine] = []
        var skipped = 0
        for name in files.sorted() where name.hasSuffix(".jsonl") && String(name.prefix(10)) >= first {
            let url = dir.appendingPathComponent(name)
            let size = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0
            guard size <= fileMaxBytes, let data = try? Data(contentsOf: url) else { skipped += 1; continue }
            let (l, s) = parse(data)
            lines += l
            skipped += s
        }
        return ActivityLog(runs: group(lines.filter { $0.at >= since }), skipped: skipped)
    }

    /// The lines of one file. A last line without its newline is a write a
    /// crash cut: skipped and not counted.
    static func parse(_ data: Data) -> ([ActivityLine], Int) {
        var parts = data.split(separator: UInt8(ascii: "\n"), omittingEmptySubsequences: false)
        if data.last != UInt8(ascii: "\n") { parts.removeLast() }
        let dec = engineDecoder()
        var out: [ActivityLine] = []
        var bad = 0
        for p in parts where !p.isEmpty {
            let raw = Data(p)
            guard (try? checkSchema(raw, kind: .activity)) != nil, let l = try? dec.decode(ActivityLine.self, from: raw),
                  !l.run.isEmpty, !l.type.isEmpty else {
                bad += 1
                continue
            }
            out.append(l)
        }
        return (out, bad)
    }

    /// Lines by run, newest run first.
    static func group(_ lines: [ActivityLine]) -> [ActivityRun] {
        var byID: [String: [ActivityLine]] = [:]
        var order: [String] = []
        for l in lines {
            if byID[l.run] == nil { order.append(l.run) }
            byID[l.run, default: []].append(l)
        }
        return order.map { id in
            let ls = byID[id]!
            return ActivityRun(id: id, at: ls.map(\.at).min()!, lines: ls)
        }
        .sorted { $0.at > $1.at }
    }
}

extension EnginePaths {
    public var activity: URL { support.appendingPathComponent("activity", isDirectory: true) }
    public var config: URL { support.appendingPathComponent("config.json") }
}
