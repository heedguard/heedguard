import Foundation

/// config.json as the window "Settings" needs it (docs/file-formats.md).
/// The app reads it and changes it only through `heedguard config`.
public struct EngineConfig: Decodable, Sendable, Equatable {
    public struct Folder: Decodable, Sendable, Equatable {
        public let path: String
        public let exclude: [String]?
    }

    public struct Server: Decodable, Sendable, Equatable {
        public let alias: String
        public let mode: String?
        /// Scheduled scans read it even if connecting may ask for approval.
        public let allowPrompts: Bool?

        enum CodingKeys: String, CodingKey { case alias, mode, allowPrompts = "allow_prompts" }
    }

    public struct Schedule: Decodable, Sendable, Equatable {
        public let advisoriesOnPower: String
        public let advisoriesOnBattery: String
        public let scan: String
        public let watch: Bool?

        enum CodingKeys: String, CodingKey {
            case advisoriesOnPower = "advisories_on_power", advisoriesOnBattery = "advisories_on_battery", scan, watch
        }
    }

    public struct Triage: Decodable, Sendable, Equatable {
        public let enabled: Bool
    }

    public struct SendToClaude: Decodable, Sendable, Equatable {
        public let target: String
    }

    public struct Checks: Decodable, Sendable, Equatable {
        public let appVersions: Bool?
        public let allCVEs: Bool?
        public let ownVersion: Bool?
        public let recentDays: Int?
        public let shellHistory: Bool?
        enum CodingKeys: String, CodingKey {
            case appVersions = "app_versions", allCVEs = "all_cves", ownVersion = "own_version", recentDays = "recent_days"
            case shellHistory = "shell_history"
        }
    }

    /// Folders outside home walked too; home is walked by default.
    public let watchedFolders: [Folder]
    /// Folders never walked (version 2).
    public let excludedFolders: [String]
    public let servers: [Server]
    public let schedule: Schedule
    public let triage: Triage
    public let sendToClaude: SendToClaude
    public let checks: Checks?

    enum CodingKeys: String, CodingKey {
        case watchedFolders = "watched_folders", excludedFolders = "excluded_folders", servers, schedule, triage, checks
        case sendToClaude = "send_to_claude"
    }

    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        let def = EngineConfig.defaults
        watchedFolders = try c.decodeIfPresent([Folder].self, forKey: .watchedFolders) ?? []
        excludedFolders = try c.decodeIfPresent([String].self, forKey: .excludedFolders) ?? []
        servers = try c.decodeIfPresent([Server].self, forKey: .servers) ?? []
        schedule = try c.decodeIfPresent(Schedule.self, forKey: .schedule) ?? def.schedule
        triage = try c.decodeIfPresent(Triage.self, forKey: .triage) ?? def.triage
        sendToClaude = try c.decodeIfPresent(SendToClaude.self, forKey: .sendToClaude) ?? def.sendToClaude
        checks = try c.decodeIfPresent(Checks.self, forKey: .checks)
    }

    init(schedule: Schedule, triage: Triage, sendToClaude: SendToClaude) {
        watchedFolders = []
        excludedFolders = []
        servers = []
        self.schedule = schedule
        self.triage = triage
        self.sendToClaude = sendToClaude
        checks = nil
    }

    /// What a missing file means (internal/config.Default).
    public static let defaults = EngineConfig(
        schedule: Schedule(advisoriesOnPower: "2h", advisoriesOnBattery: "6h", scan: "24h", watch: true),
        triage: Triage(enabled: false), sendToClaude: SendToClaude(target: "desktop"))

    /// What changes between scans is read unless the key says otherwise.
    public var watch: Bool { schedule.watch ?? true }

    /// Outdated apps are checked unless the key says otherwise.
    public var appVersions: Bool { checks?.appVersions ?? true }

    /// The list of every CVE is kept unless the key says otherwise.
    public var allCVEs: Bool { checks?.allCVEs ?? true }

    /// HeedGuard's own version is checked unless the key says otherwise.
    public var ownVersion: Bool { checks?.ownVersion ?? true }

    /// For how many days a version counts as just published; 0 is off.
    public var recentDays: Int { checks?.recentDays ?? 7 }

    /// The shell's history says when a tool was last used. nil is on too, but
    /// the user has not been told yet, and until then nothing is read.
    public var shellHistory: Bool? { checks?.shellHistory }
}

extension EnginePaths {
    /// config.json, or the defaults when there is none.
    public func readConfig() throws -> EngineConfig {
        let data: Data
        do {
            data = try Data(contentsOf: config)
        } catch let e as CocoaError where e.code == .fileReadNoSuchFile {
            return .defaults
        }
        _ = try checkSchema(data, kind: .config)
        return try JSONDecoder().decode(EngineConfig.self, from: data)
    }
}

/// A duration as Go writes it ("2h", "1h30m0s", "45m"), in seconds.
public func goDuration(_ s: String) -> TimeInterval? {
    var total: TimeInterval = 0
    var number = ""
    var any = false
    for ch in s {
        if ch.isNumber || ch == "." {
            number.append(ch)
            continue
        }
        guard let n = Double(number) else { return nil }
        switch ch {
        case "h": total += n * 3600
        case "m": total += n * 60
        case "s": total += n
        default: return nil
        }
        number = ""
        any = true
    }
    return any && number.isEmpty ? total : nil
}

/// The choices of the section "Frequency": a few fixed
/// values within what the engine accepts, plus the current one when the
/// terminal set another.
public enum Frequency {
    public static let advisoriesOnPower: [TimeInterval] = [3600, 2 * 3600, 6 * 3600]
    public static let advisoriesOnBattery: [TimeInterval] = [2 * 3600, 6 * 3600, 12 * 3600]
    public static let scan: [TimeInterval] = [12 * 3600, 24 * 3600, 72 * 3600]
    /// Days a version is pointed out as just published; 0 is off.
    public static let recentDays = [0, 3, 7, 14]

    public static func recentOptions(current: Int) -> [Int] {
        recentDays.contains(current) ? recentDays : (recentDays + [current]).sorted()
    }

    public static func options(_ fixed: [TimeInterval], current: String) -> [TimeInterval] {
        guard let c = goDuration(current), !fixed.contains(c) else { return fixed }
        return (fixed + [c]).sorted()
    }

    /// The value `heedguard config set` takes: "2h", "90m".
    public static func value(_ t: TimeInterval) -> String {
        let s = Int(t)
        if s % 3600 == 0 { return "\(s / 3600)h" }
        if s % 60 == 0 { return "\(s / 60)m" }
        return "\(s)s"
    }
}

extension PanelText {
    /// "point out for 7 days", or that it is off.
    public func recentDays(_ n: Int) -> String { n == 0 ? l("settings.recent_off") : l("settings.recent_days", n) }

    /// "every 2 h", "cada 2 h".
    public func every(_ t: TimeInterval) -> String {
        let f = DateComponentsFormatter()
        var cal = Calendar(identifier: .gregorian)
        cal.locale = l.locale
        f.calendar = cal
        f.unitsStyle = .abbreviated
        f.allowedUnits = [.day, .hour, .minute]
        return l("settings.every", f.string(from: t) ?? "")
    }
}
