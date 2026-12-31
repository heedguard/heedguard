import Foundation

/// findings.json as the app reads it (docs/file-formats.md). Every field the
/// engine may omit is optional: absent and null mean the same. Values from
/// outside (package names, paths, IDs) are plain text, never markup or links;
/// only `Command.text` is meant to be copied.
public struct FindingsDocument: Decodable, Sendable {
    public let engineVersion: String?
    public let generatedAt: Date?
    public let scan: Scan
    public let advisories: Advisories
    public let baselineAt: Date?
    public let summary: FindingsSummary
    public let sites: [Site]
    public let findings: [Finding]
    public let notVerifiable: [NotVerifiable]

    enum CodingKeys: String, CodingKey {
        case engineVersion = "engine_version", generatedAt = "generated_at", scan, advisories
        case baselineAt = "baseline_at", summary, sites, findings, notVerifiable = "not_verifiable"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        engineVersion = try c.decodeIfPresent(String.self, forKey: .engineVersion)
        generatedAt = try c.decodeIfPresent(Date.self, forKey: .generatedAt)
        scan = try c.decodeIfPresent(Scan.self, forKey: .scan) ?? Scan(startedAt: nil, finishedAt: nil, machines: [])
        advisories = try c.decodeIfPresent(Advisories.self, forKey: .advisories) ?? Advisories(updatedAt: nil)
        baselineAt = try c.decodeIfPresent(Date.self, forKey: .baselineAt)
        summary = try c.decode(FindingsSummary.self, forKey: .summary)
        sites = try c.decodeIfPresent([Site].self, forKey: .sites) ?? []
        findings = try c.decodeIfPresent([Finding].self, forKey: .findings) ?? []
        notVerifiable = try c.decodeIfPresent([NotVerifiable].self, forKey: .notVerifiable) ?? []
    }

    public struct Scan: Decodable, Sendable {
        public let startedAt: Date?
        public let finishedAt: Date?
        public let machines: [Machine]

        enum CodingKeys: String, CodingKey {
            case startedAt = "started_at", finishedAt = "finished_at", machines
        }

        public init(startedAt: Date?, finishedAt: Date?, machines: [Machine]) {
            self.startedAt = startedAt
            self.finishedAt = finishedAt
            self.machines = machines
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            startedAt = try c.decodeIfPresent(Date.self, forKey: .startedAt)
            finishedAt = try c.decodeIfPresent(Date.self, forKey: .finishedAt)
            machines = try c.decodeIfPresent([Machine].self, forKey: .machines) ?? []
        }
    }

    public struct Machine: Decodable, Sendable, Equatable {
        public let id: String
        public let name: String
        public let kind: String
        public let scannedAt: Date?
        public let packages: Int?
        public let status: String
        public let error: String?
        /// Why a server was not read, which `ServerError` says in words.
        public let errorCode: String?
        /// A server's distribution, as its os-release names it.
        public let distro: String?

        enum CodingKeys: String, CodingKey {
            case id, name, kind, scannedAt = "scanned_at", packages, status, error, errorCode = "error_code", distro
        }

        /// This Mac (docs/file-formats.md: `machine` is `local`).
        public var isLocal: Bool { id == "local" }
    }

    public struct Advisories: Decodable, Sendable {
        public let updatedAt: Date?
        enum CodingKeys: String, CodingKey { case updatedAt = "updated_at" }
    }

    public struct Site: Decodable, Sendable, Equatable {
        public let id: String
        public let machine: String
        public let kind: String
        public let path: String
        public let name: String
        public let active: Bool?
        public let mutedUntil: String?
        public let command: Command?

        enum CodingKeys: String, CodingKey {
            case id, machine, kind, path, name, active, mutedUntil = "muted_until", command
        }
    }

    public struct Command: Decodable, Sendable, Equatable {
        public let template: String
        public let text: String
        public let fixes: Int?
        /// A text to write in a file, not a shell command.
        public let paste: Bool?
    }

    public struct Finding: Decodable, Sendable, Equatable {
        public let id: String
        public let kind: String
        public let ecosystem: String?
        public let package: String?
        public let check: String?
        public let machine: String?
        public let aliases: [String]
        public let advisories: [AdvisoryRef]
        public let level: Level
        public let levelReasons: [String]
        public let severity: Severity?
        public let kev: KEV?
        public let fix: Fix?
        public let state: String
        public let decision: Decision?
        public let new: Bool
        public let countsForIcon: Bool
        public let firstSeen: Date?
        public let resolvedAt: Date?
        public let resolution: Resolution?
        /// Of an eol finding: the runtime line without support.
        public let support: Support?
        /// Of a recent finding: when the version was published.
        public let published: Date?
        public let locations: [Location]

        enum CodingKeys: String, CodingKey {
            case id, kind, ecosystem, package, check, machine, aliases, advisories, level
            case levelReasons = "level_reasons", severity, kev, fix, state, decision, new
            case countsForIcon = "counts_for_icon", firstSeen = "first_seen", resolvedAt = "resolved_at"
            case resolution, support, published, locations
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            id = try c.decode(String.self, forKey: .id)
            kind = try c.decode(String.self, forKey: .kind)
            ecosystem = try c.decodeIfPresent(String.self, forKey: .ecosystem)
            package = try c.decodeIfPresent(String.self, forKey: .package)
            check = try c.decodeIfPresent(String.self, forKey: .check)
            machine = try c.decodeIfPresent(String.self, forKey: .machine)
            aliases = try c.decodeIfPresent([String].self, forKey: .aliases) ?? []
            advisories = try c.decodeIfPresent([AdvisoryRef].self, forKey: .advisories) ?? []
            level = try c.decode(Level.self, forKey: .level)
            levelReasons = try c.decodeIfPresent([String].self, forKey: .levelReasons) ?? []
            severity = try c.decodeIfPresent(Severity.self, forKey: .severity)
            kev = try c.decodeIfPresent(KEV.self, forKey: .kev)
            fix = try c.decodeIfPresent(Fix.self, forKey: .fix)
            state = try c.decode(String.self, forKey: .state)
            decision = try c.decodeIfPresent(Decision.self, forKey: .decision)
            new = try c.decodeIfPresent(Bool.self, forKey: .new) ?? false
            countsForIcon = try c.decodeIfPresent(Bool.self, forKey: .countsForIcon) ?? false
            firstSeen = try c.decodeIfPresent(Date.self, forKey: .firstSeen)
            resolvedAt = try c.decodeIfPresent(Date.self, forKey: .resolvedAt)
            resolution = try c.decodeIfPresent(Resolution.self, forKey: .resolution)
            support = try c.decodeIfPresent(Support.self, forKey: .support)
            published = try c.decodeIfPresent(Date.self, forKey: .published)
            locations = try c.decodeIfPresent([Location].self, forKey: .locations) ?? []
        }
    }

    public struct Support: Decodable, Sendable, Equatable {
        public let line: String
        public let since: String?
        public let moveTo: String?

        enum CodingKeys: String, CodingKey {
            case line, since, moveTo = "move_to"
        }
    }

    public enum Level: String, Decodable, Sendable, Comparable {
        case urgent, warning, info

        var rank: Int { self == .urgent ? 0 : self == .warning ? 1 : 2 }
        public static func < (a: Level, b: Level) -> Bool { a.rank < b.rank }
    }

    public struct AdvisoryRef: Decodable, Sendable, Equatable {
        public let id: String
        public let source: String?
    }

    public struct Severity: Decodable, Sendable, Equatable {
        public let cvssVector: String?
        public let cvssScore: Double?
        public let text: String?
        /// The identifier it comes from.
        public let from: String?
        enum CodingKeys: String, CodingKey { case cvssVector = "cvss_vector", cvssScore = "cvss_score", text, from }

        /// CRITICAL, HIGH, MODERATE or LOW, as the engine ranks it: by its
        /// score when there is one, else by its text. Nil is unscored.
        var bucket: String? {
            if cvssVector != nil {
                switch cvssScore ?? 0 {
                case 9...: return "CRITICAL"
                case 7..<9: return "HIGH"
                case 4..<7: return "MODERATE"
                case let s where s > 0: return "LOW"
                default: return nil
                }
            }
            return word
        }

        /// The one to show: its text, which in a distribution is the priority
        /// it gives the advisory, else its score's. Homebrew's have no text.
        var shown: String? { word ?? bucket }

        private var word: String? {
            let t = text?.uppercased()
            return t == "MEDIUM" ? "MODERATE" : t.flatMap { PanelText.severities.contains($0) ? $0 : nil }
        }
    }

    /// In CISA KEV: since when, and which of its IDs.
    public struct KEV: Decodable, Sendable, Equatable {
        public let added: String?
        public let ids: [String]?
    }

    public struct Fix: Decodable, Sendable, Equatable {
        public let status: String
        public let versions: [String]?
        public let dependsOn: String?
        /// Another package must change first. Without one, the status
        /// says only that no command fixes it, as for a running kernel.
        public var blocked: Bool { status == "depends_on" && dependsOn?.isEmpty == false }
        enum CodingKeys: String, CodingKey { case status, versions, dependsOn = "depends_on" }
    }

    public struct Decision: Decodable, Sendable, Equatable {
        public let id: String
        public let action: String
        public let until: String?
        public let pendingConfirmation: Bool?
        /// The muted repo, when the decision covers all of it.
        public let repo: String?
        enum CodingKeys: String, CodingKey {
            case id, action, until, repo, pendingConfirmation = "pending_confirmation"
        }
    }

    public struct Resolution: Decodable, Sendable, Equatable {
        public let kind: String
        public let detail: String?
        public let detailReasons: [Reason]?

        enum CodingKeys: String, CodingKey { case kind, detail, detailReasons = "detail_reasons" }
    }

    public struct Location: Decodable, Sendable, Equatable {
        public let machine: String
        public let site: String?
        public let path: String?
        public let version: String?
        /// Of an outdated cask or app: its name and newest version.
        public let package: String?
        public let latest: String?
        /// The version that fixes this location, and whether it is another
        /// major version.
        public let fixed: String?
        public let fixedMajor: Bool?
        /// A test input, though others of the finding may not be.
        public let testData: Bool?
        public let relation: String?
        public let scope: String?
        public let fixKind: String?
        public let command: Command?
        public let commandUnavailable: String?
        /// `commandUnavailable` in codes, which `PanelText` says.
        public let unavailableReasons: [Reason]?
        /// What may stop the command without it saying so.
        public let commandNote: String?
        let noteReasons: [Reason]?
        /// What installs a runtime's version again once removed.
        public let pinnedBy: [Pin]?
        /// What says it could be removed instead of updated.
        public let unneeded: Unneeded?
        /// Of a malicious package no longer installed here: the days
        /// (YYYY-MM-DD) of the first and last scans that saw it.
        public let seenFrom: String?
        public let seenUntil: String?
        /// The versions the malware reports list, when `version` is not one
        /// of them, and how many more they list.
        public let namedVersions: [String]?
        public let moreNamed: Int?
        /// Of a malicious package in a lockfile: "absent" when no copy is
        /// installed, "script" when there is one with an install script.
        public let install: String?

        enum CodingKeys: String, CodingKey {
            case machine, site, path, version, package, latest, fixed, relation, scope, fixKind = "fix_kind", command
            case fixedMajor = "fixed_major", testData = "test_data"
            case commandUnavailable = "command_unavailable", unavailableReasons = "command_unavailable_reasons"
            case commandNote = "command_note", noteReasons = "command_note_reasons"
            case unneeded, pinnedBy = "pinned_by", seenFrom = "seen_from", seenUntil = "seen_until"
            case namedVersions = "named_versions", moreNamed = "more_named", install
        }
    }

    /// A fact the engine checked, in English and in codes, and the command
    /// that removes it, if there is one apart from the fix.
    public struct Unneeded: Decodable, Sendable, Equatable {
        public let text: String
        public let reasons: [Reason]?
        public let command: Command?
        public let hasPrograms: Bool?

        enum CodingKeys: String, CodingKey { case text, reasons, command, hasPrograms = "has_programs" }
    }

    /// A Volta tool (`volta-tool`: name, version) or a project
    /// (`volta-project`: its folder) that asks for a runtime's version.
    public struct Pin: Decodable, Sendable, Equatable {
        public let kind: String
        public let name: String?
        public let version: String?
        public let path: String
    }

    public struct NotVerifiable: Decodable, Sendable, Equatable {
        public let machine: String
        public let check: String
        public let reason: String
        public let detail: String?
        public let detailReasons: [Reason]?

        enum CodingKeys: String, CodingKey { case machine, check, reason, detail, detailReasons = "detail_reasons" }
    }

    /// A sentence of the engine as a code and its arguments
    /// (docs/file-formats.md, "Reasons").
    public struct Reason: Decodable, Sendable, Equatable {
        public let code: String
        public let args: [String]?
    }
}

/// Largest findings.json the app reads (docs/file-formats.md): anything
/// larger is an error, not a partial read.
public let findingsMaxBytes = 64 << 20

public enum ReadError: Error, Equatable {
    case tooLarge(bytes: Int, limit: Int)
}

/// Checks the size and the header of findings.json and decodes it.
public func readFindings(_ data: Data) throws -> FindingsDocument {
    guard data.count <= findingsMaxBytes else {
        throw ReadError.tooLarge(bytes: data.count, limit: findingsMaxBytes)
    }
    _ = try checkSchema(data, kind: .findings)
    return try engineDecoder().decode(FindingsDocument.self, from: data)
}

/// A decoder for the engine's times: RFC 3339 in UTC, with or without
/// fractional seconds (Go writes them when they are not zero).
func engineDecoder() -> JSONDecoder {
    let dec = JSONDecoder()
    dec.dateDecodingStrategy = .custom { d in
        let s = try d.singleValueContainer().decode(String.self)
        if let t = parseTime(s) { return t }
        throw DecodingError.dataCorrupted(.init(codingPath: d.codingPath, debugDescription: "not an RFC 3339 time: \(s)"))
    }
    return dec
}

func parseTime(_ s: String) -> Date? {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let t = f.date(from: s) { return t }
    f.formatOptions = [.withInternetDateTime]
    return f.date(from: s)
}
