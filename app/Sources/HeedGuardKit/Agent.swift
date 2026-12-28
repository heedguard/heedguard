import Foundation

/// The LaunchAgent the app registers from its bundle with SMAppService.
/// It runs `heedguard run` from Contents/MacOS.
public enum BundledAgent {
    /// Its plist, in Contents/Library/LaunchAgents.
    public static let plistName = "dev.heedguard.agent.plist"
    /// Its launchd label.
    public static let label = "dev.heedguard.agent"

    /// Its status in macOS, as the app needs it.
    public enum Status: Sendable { case enabled, missing, waitsForApproval }
    public enum Launch: Equatable, Sendable { case nothing, register, askForApproval }

    /// What to do about it when the app opens. The welcome registers it, but
    /// uninstalling with Homebrew and installing again leaves the welcome
    /// done and no agent, and nothing would scan. Turned off in System
    /// Settings, it waits for approval: that is the user's choice, so the
    /// app only says it.
    public static func atLaunch(welcomeDone: Bool, _ status: Status) -> Launch {
        switch status {
        case _ where !welcomeDone, .enabled: .nothing
        case .missing: .register
        case .waitsForApproval: .askForApproval
        }
    }
}

/// The marker `--unregister` leaves for `--reregister`.
///
/// `brew upgrade` runs the cask's uninstall step, which unregisters the agent,
/// and then installs the new version. The marker records which agents were
/// enabled, so the cask's uninstall script can tell an upgrade from a fresh install:
/// a fresh install registers nothing until the first launch.
public struct ReregisterMarker: Codable, Equatable, Sendable {
    public let writtenAt: Date
    public let agents: [String]

    /// How long a marker counts as an upgrade in progress.
    public static let maxAge: TimeInterval = 10 * 60

    enum CodingKeys: String, CodingKey {
        case writtenAt = "written_at"
        case agents
    }

    public init(writtenAt: Date, agents: [String]) {
        self.writtenAt = writtenAt
        self.agents = agents
    }

    public func encoded() throws -> Data {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        enc.outputFormatting = .sortedKeys
        return try enc.encode(self)
    }

    public enum Verdict: Equatable, Sendable {
        /// Register these agents again.
        case reregister([String])
        case unreadable
        /// Too old, or from the future: not an upgrade in progress.
        case stale(seconds: Int)
    }

    /// What to do with a marker read at `now`. Anyone running as the user can
    /// write the marker, so only the agents in `known` are ever registered.
    public static func verdict(_ data: Data, now: Date, known: Set<String>) -> Verdict {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        guard let m = try? dec.decode(ReregisterMarker.self, from: data) else { return .unreadable }
        let age = now.timeIntervalSince(m.writtenAt)
        guard age >= 0, age <= maxAge else { return .stale(seconds: Int(age)) }
        var seen = Set<String>()
        return .reregister(m.agents.filter { known.contains($0) && seen.insert($0).inserted })
    }
}
