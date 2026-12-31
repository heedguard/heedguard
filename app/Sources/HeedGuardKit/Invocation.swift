import Foundation

/// A run of the engine the app asks for: the executable and its arguments,
/// passed as a list to Process, never through a shell.
/// The app writes nothing itself: every change goes through the engine,
/// which validates it and holds the lock.
public struct Invocation: Equatable, Sendable {
    public let executable: URL
    public let arguments: [String]
}

public enum InvocationError: Error, Equatable {
    /// Not a finding ID (`F-` and Crockford base32) or a decision ID.
    case badID(String)
    case emptyReason
    case reasonTooLong(Int)
    case badPath(String)
    case badAlias(String)
    case badDate
}

/// Builds the engine invocations the interface needs. Everything that ends
/// up as an argument is checked here too, although the engine checks it
/// again. A positional argument never starts with "-", so it cannot pass as
/// a flag.
public struct Engine: Sendable {
    public let executable: URL

    /// The engine inside the app bundle (Contents/MacOS/heedguard).
    public static func bundled(in app: Bundle = .main) -> Engine {
        Engine(executable: app.bundleURL.appendingPathComponent("Contents/MacOS/heedguard"))
    }

    public init(executable: URL) { self.executable = executable }

    /// The engine the app runs: the one in its bundle, else (a build run
    /// outside a bundle, while developing) the CLI where the cask or
    /// `go install` puts it. Nil when there is none.
    public static func locate(bundle: Bundle = .main, fallbacks: [String] = devFallbacks) -> Engine? {
        let fm = FileManager.default
        let bundled = Engine.bundled(in: bundle).executable
        if fm.isExecutableFile(atPath: bundled.path) { return Engine(executable: bundled) }
        guard bundle.bundleURL.pathExtension != "app" else { return nil }
        return fallbacks.first(where: fm.isExecutableFile(atPath:)).map { Engine(executable: URL(fileURLWithPath: $0)) }
    }

    /// Where a developer's CLI is: the cask's, then `go install`'s.
    public static var devFallbacks: [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return ["/opt/homebrew/bin/heedguard", "/usr/local/bin/heedguard", home + "/go/bin/heedguard"]
    }

    /// Where Homebrew links the commands of a cask.
    public static let caskLinks = ["/opt/homebrew/bin/heedguard", "/usr/local/bin/heedguard"]

    /// How a line for the terminal calls this engine: by its name
    /// when the cask linked it, else by its whole path, since the app puts
    /// nothing in the PATH.
    public func terminalName(links: [String] = caskLinks) -> String {
        let mine = executable.resolvingSymlinksInPath().path
        let linked = links.contains { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path == mine }
        return linked ? "heedguard" : shellQuote(executable.path)
    }

    /// Decision reasons, as decisions.json allows (docs/file-formats.md).
    public static let reasonMax = 500

    public func scan() -> Invocation { run(["scan"]) }

    public func update() -> Invocation { run(["update"]) }

    /// "Check again": reads only what these findings are about.
    public func recheck(findings: [String]) throws -> Invocation {
        run(["scan", "--quiet"] + (try findings.flatMap { ["--finding", try findingID($0)] }))
    }

    public func version() -> Invocation { run(["version"]) }

    /// Logs that "Send to Claude" was used, and where.
    /// A group goes in one line of the log.
    public func logSentToClaude(findings: [String], to place: String) throws -> Invocation {
        guard ["desktop", "cli", "clipboard"].contains(place) else { throw InvocationError.badID(place) }
        return run(["log", "sent-to-claude"] + (try findings.prefix(1000).map(findingID)) + [place])
    }

    /// Removes the command-line beta's LaunchAgent, if `heedguard schedule install` left one.
    public func scheduleUninstall() -> Invocation { run(["schedule", "uninstall"]) }

    /// Retires the command-line beta's LaunchAgent once the bundle's agent runs:
    /// quiet when there is none, otherwise logged and said on stdout.
    public func scheduleRetire() -> Invocation { run(["schedule", "retire"]) }

    /// Mute a finding until the end of a day (`YYYY-MM-DD`, local time).
    public func mute(finding: String, until: DateComponents, reason: String) throws -> Invocation {
        run(["mute", try findingID(finding), "--reason", try checked(reason), "--until", try day(until)])
    }

    public func acceptRisk(finding: String, reason: String) throws -> Invocation {
        run(["mute", try findingID(finding), "--reason", try checked(reason), "--accept-risk"])
    }

    public func muteRepo(path: String, until: DateComponents, reason: String) throws -> Invocation {
        run(["mute", "--repo", try absolute(path), "--reason", try checked(reason), "--until", try day(until)])
    }

    public func revoke(decision: String) throws -> Invocation {
        run(["mute", "--revoke", try decisionID(decision)])
    }

    /// Confirms a malicious or KEV mute made from the terminal. The engine
    /// accepts it only when its parent process is the signed app.
    public func confirm(decision: String) throws -> Invocation {
        run(["mute", "--confirm", try decisionID(decision)])
    }

    private func decisionID(_ id: String) throws -> String {
        guard id.wholeMatch(of: /D-[0-9A-HJKMNP-TV-Z]{10}/) != nil else { throw InvocationError.badID(id) }
        return id
    }

    public func addFolder(_ path: String, exclude: [String] = []) throws -> Invocation {
        var args = ["config", "add-folder", try absolute(path)]
        if !exclude.isEmpty {
            for name in exclude where name.isEmpty || name.contains(",") || name.contains("/") || name.hasPrefix("-") {
                throw InvocationError.badPath(name)
            }
            args += ["--exclude", exclude.joined(separator: ",")]
        }
        return run(args)
    }

    /// Stops watching a folder outside home. Like `removeServer`, the engine
    /// takes it from the app without asking again: ask first.
    public func removeFolder(_ path: String) throws -> Invocation {
        run(["config", "remove-folder", try absolute(path)])
    }

    /// Stops walking a folder in home. The engine takes it from the app
    /// without asking again: the app asked.
    public func addExcluded(_ path: String) throws -> Invocation {
        run(["config", "add-exclude", try absolute(path)])
    }

    public func removeExcluded(_ path: String) throws -> Invocation {
        run(["config", "remove-exclude", try absolute(path)])
    }

    /// An alias of ~/.ssh/config or [user@]server[:port].
    /// `allowPrompts` lets scheduled scans read it even if connecting may
    /// ask for approval (1Password's or Secretive's agent, a security key).
    public func addServer(_ alias: String, deployPaths: [String] = [], allowPrompts: Bool = false) throws -> Invocation {
        var args = ["config", "add-server", try serverAlias(alias)]
        if !deployPaths.isEmpty {
            for p in deployPaths where p.contains(",") { throw InvocationError.badPath(p) }
            args += ["--deploy-path", try deployPaths.map(absolute).joined(separator: ",")]
        }
        if allowPrompts { args.append("--allow-prompts") }
        return run(args)
    }

    /// The aliases of ~/.ssh/config, to suggest them.
    public func sshHosts() -> Invocation { run(["config", "ssh-hosts", "--json"]) }

    /// Where ssh connects for an alias; it does not connect.
    public func sshHost(_ alias: String) throws -> Invocation {
        run(["config", "ssh-hosts", try serverAlias(alias), "--json"])
    }

    public func removeServer(_ alias: String) throws -> Invocation {
        run(["config", "remove-server", try serverAlias(alias)])
    }

    public func setConfig(_ key: ConfigKey, _ value: String) throws -> Invocation {
        run(["config", "set", key.rawValue, try checked(value)])
    }

    public enum ConfigKey: String, Sendable, CaseIterable {
        case appVersions = "checks.app_versions"
        case allCVEs = "checks.all_cves"
        case ownVersion = "checks.own_version"
        case recentDays = "checks.recent_days"
        case shellHistory = "checks.shell_history"
        case advisoriesOnBattery = "schedule.advisories_on_battery"
        case advisoriesOnPower = "schedule.advisories_on_power"
        case scan = "schedule.scan"
        case watch = "schedule.watch"
        case sendToClaude = "send_to_claude.target"
        case triageDailyCap = "triage.daily_cap"
        case triageEnabled = "triage.enabled"
        case triageModel = "triage.model"
    }

    private func run(_ args: [String]) -> Invocation { Invocation(executable: executable, arguments: args) }

    private func findingID(_ id: String) throws -> String {
        guard id.wholeMatch(of: /F-[0-9A-HJKMNP-TV-Z]{10}/) != nil else { throw InvocationError.badID(id) }
        return id
    }

    private func checked(_ text: String) throws -> String {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { throw InvocationError.emptyReason }
        guard t.count <= Self.reasonMax else { throw InvocationError.reasonTooLong(t.count) }
        // After a flag, Go's flag package takes the next argument as its
        // value even when it starts with "-".
        return t
    }

    /// The line that connects to a server from a terminal, or nil when the
    /// engine would not take it: an alias of ~/.ssh/config or
    /// [user@]server[:port], with an IPv6 address in brackets. Its
    /// parts need no quoting.
    static func sshCommand(_ server: String) -> String? {
        let form = /(?<user>[A-Za-z0-9_][A-Za-z0-9._\-]{0,63}@)?(?:(?<name>[A-Za-z0-9][A-Za-z0-9._\-]{0,252})|\[(?<ip>[0-9A-Fa-f:.]{2,45})\])(?::(?<port>[1-9][0-9]{0,4}))?/
        guard let m = server.wholeMatch(of: form), let host = m.name ?? m.ip else { return nil }
        if let ip = m.ip, !ip.contains(":") { return nil }
        var port = ""
        if let p = m.port {
            guard let n = Int(p), n <= 65535 else { return nil }
            port = "-p \(n) "
        }
        return "ssh " + port + (m.user.map(String.init) ?? "") + host
    }

    private func serverAlias(_ alias: String) throws -> String {
        guard Self.sshCommand(alias) != nil else { throw InvocationError.badAlias(alias) }
        return alias
    }

    private func absolute(_ path: String) throws -> String {
        guard path.hasPrefix("/"), !path.contains("\0"), !path.unicodeScalars.contains(where: { $0.value < 0x20 }) else {
            throw InvocationError.badPath(path)
        }
        return path
    }

    private func day(_ d: DateComponents) throws -> String {
        guard let y = d.year, let m = d.month, let dd = d.day, (1...12).contains(m), (1...31).contains(dd), y >= 2000 else {
            throw InvocationError.badDate
        }
        return String(format: "%04d-%02d-%02d", y, m, dd)
    }
}
