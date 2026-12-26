import Foundation

/// What `heedguard config ssh-hosts --json` prints (docs/file-formats.md):
/// the aliases to suggest in "Add server", or where a server connects.
public struct SSHHosts: Decodable, Sendable, Equatable {
    public struct Host: Decodable, Sendable, Equatable {
        public let alias: String
        public let hostName: String
        public let user: String?
        public let port: String?
        /// The proxy it goes through: "ProxyJump bastion".
        public let via: String?
        /// Why connecting may ask for approval, in the engine's English.
        public let prompts: [String]?
        /// Nothing in the SSH configuration names it.
        public let notConfigured: Bool?

        enum CodingKeys: String, CodingKey {
            case alias, hostName = "host_name", user, port, via, prompts, notConfigured = "not_configured"
        }

        /// A plain name ssh takes as a host name: maybe a mistyped alias.
        public var mayBeMistyped: Bool { notConfigured == true && !alias.contains("@") }

        public var asks: Bool { !(prompts ?? []).isEmpty }

        /// "deploy@203.0.113.7:2222"; port 22 goes without saying.
        public var destination: String {
            var s = hostName.contains(":") ? "[\(hostName)]" : hostName
            if let u = user, !u.isEmpty { s = u + "@" + s }
            if let p = port, !p.isEmpty, p != "22" { s += ":" + p }
            return s
        }
    }

    public let aliases: [String]?
    /// Absent when no server was asked for.
    public let host: Host?

    public static func read(_ json: String) throws -> SSHHosts {
        let data = Data(json.utf8)
        _ = try checkSchema(data, kind: .sshHosts)
        return try JSONDecoder().decode(SSHHosts.self, from: data)
    }
}

/// Why a server was not read: the kinds of the engine's internal/remote,
/// and `prompts` (docs/file-formats.md, `error_code`).
public enum ServerError: String, CaseIterable, Sendable {
    case keyRejected = "key_rejected"
    case agentEmpty = "agent_empty"
    case noAgent = "no_agent"
    case hostKeyUnknown = "host_key_unknown"
    case hostKeyChanged = "host_key_changed"
    case unresolvable, unreachable, timeout
    case tooLarge = "too_large"
    case badOutput = "bad_output"
    case prompts
    /// Connected, but not all of its packages could be read.
    case partialRead = "partial_read"
    /// ssh's own message, which only the engine's text has.
    case other

    /// The command of its step, run on this Mac. None for a changed host
    /// key: connecting is what must not be done before asking.
    public func command(alias: String) -> String? {
        switch self {
        case .keyRejected, .hostKeyUnknown: Engine.sshCommand(alias)
        case .agentEmpty, .noAgent: "ssh-add --apple-use-keychain"
        default: nil
        }
    }
}

extension MachineGroup {
    /// The command that cures the failed read, if there is one.
    public var errorCommand: String? {
        guard readFailed, let k = errorCode.flatMap(ServerError.init(rawValue:)) else { return nil }
        return k.command(alias: id)
    }
}

extension PanelText {
    /// Why a server was not read, with its step. A kind without a text, or
    /// a file from an older engine, gives the engine's words.
    func serverError(_ g: MachineGroup) -> String {
        guard let k = g.errorCode.flatMap(ServerError.init(rawValue:)), k != .other else { return g.error ?? "" }
        return l("server.error.\(k.rawValue)")
    }

    /// The line under a server in Settings; one just added has not been
    /// in a scan yet.
    public func serverLine(_ alias: String, in p: Panel, now: Date) -> String {
        p.machines.first { $0.id == alias && !$0.isLocal }.flatMap { machineStatus($0, now: now) } ?? l("settings.server_new")
    }

    /// "Connects to deploy@203.0.113.7:2222, through ProxyJump bastion".
    public func connects(_ h: SSHHosts.Host) -> String {
        if let v = h.via, !v.isEmpty { return l("settings.server_connects_via", h.destination, v) }
        let s = l("settings.server_connects", h.destination)
        return h.mayBeMistyped ? s + " " + l("settings.server_not_configured", h.alias) : s
    }
}
