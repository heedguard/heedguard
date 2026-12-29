import Foundation

/// "Update" on the card of a newer HeedGuard: the one command the app runs
/// that changes something, on itself and only when the user asks for it.
/// Homebrew downloads, checks and installs; the app only starts it. The
/// command is fixed: nothing from findings.json or releases.json is in it.
public enum SelfUpgrade {
    public static let arguments = ["upgrade", "--cask", "heedguard/tap/heedguard"]
    /// The same, as the engine offers it to copy.
    static let command = "brew upgrade --cask 'heedguard/tap/heedguard'"
    /// Where Homebrew installs itself. Not looked for in the PATH.
    public static let brewPaths = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]

    public enum State: Equatable, Sendable {
        case idle, running
        /// Of the release with this version: a later one starts afresh.
        case failed(version: String, Failure)
    }

    public enum Failure: Equatable, Sendable {
        /// Homebrew ended well and the app is the same one.
        case unchanged
        /// The new version is there and macOS did not open it.
        case notReopened
        /// Homebrew's own words, if it left any.
        case homebrew(String)
    }

    /// The run for a release, or nil when the app cannot do it: the engine
    /// offers the command only when the cask installed HeedGuard, and a build
    /// run outside a bundle has nothing to replace.
    public static func invocation(_ r: NewRelease, app: URL, brew paths: [String] = brewPaths) -> Invocation? {
        guard r.command == command, app.pathExtension == "app",
              let brew = paths.first(where: FileManager.default.isExecutableFile(atPath:)) else { return nil }
        return Invocation(executable: URL(fileURLWithPath: brew), arguments: arguments)
    }

    /// Whether the card has its buttons: not while it runs, nor once the new
    /// version is in place and only waits to be opened.
    public static func offered(_ state: State, _ r: NewRelease) -> Bool {
        state != .running && state != .failed(version: r.version, .notReopened)
    }

    /// What Homebrew gets of the app's environment: who the user is, the
    /// proxy and where its own settings are. Without a terminal or a
    /// SUDO_ASKPASS it cannot ask for a password, so it fails instead.
    public static func environment(_ env: [String: String]) -> [String: String] {
        let kept = ["HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "XDG_CONFIG_HOME",
                    "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTPS_PROXY", "ALL_PROXY"]
        var out = env.filter { kept.contains($0.key) }
        out["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        for k in ["HOMEBREW_NO_COLOR", "HOMEBREW_NO_EMOJI", "HOMEBREW_NO_ENV_HINTS"] { out[k] = "1" }
        return out
    }

    /// The version and build in a bundle's Info.plist, read from the disk:
    /// Bundle keeps the one it was launched with.
    public static func installed(_ app: URL) -> String? {
        guard let data = try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let v = AppVersion.full(info) else { return nil }
        return v + " " + (info["CFBundleVersion"] as? String ?? "")
    }

    /// What went wrong, or nil when another version is in place. The version
    /// decides, not Homebrew's status: it also fails after installing, while
    /// it cleans up, and ends well when it found nothing newer.
    public static func failure(status: Int32, output: String, before: String?, after: String?) -> Failure? {
        if let after, after != before { return nil }
        return status == 0 ? .unchanged : .homebrew(message(output))
    }

    static let messageMax = 300

    /// The last error of Homebrew's output, else its last line. It is shown
    /// as plain text.
    static func message(_ output: String) -> String {
        let lines = output.replacing(/\u{1B}\[[0-9;]*[A-Za-z]/, with: "").split(whereSeparator: \.isNewline)
            .map { String($0.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F }).trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let line = lines.last { $0.hasPrefix("Error: ") }.map { String($0.dropFirst("Error: ".count)) } ?? lines.last ?? ""
        return line.count > messageMax ? line.prefix(messageMax) + "…" : line
    }
}

extension PanelText {
    /// The card's title and what it says under it while and after updating.
    public func upgrade(_ r: NewRelease, _ state: SelfUpgrade.State) -> (title: String, detail: String?) {
        switch state {
        case .running:
            return (l("release.upgrading", r.version), l("release.upgrading_detail"))
        case .failed(r.version, let why):
            switch why {
            case .unchanged: return (l("release.available", r.version), l("release.upgrade_unchanged"))
            case .notReopened: return (l("release.upgrade_installed", r.version), l("release.upgrade_not_reopened"))
            case .homebrew(let m):
                return (l("release.upgrade_failed"), m.isEmpty ? l("release.upgrade_no_reason") : l("release.upgrade_homebrew", m))
            }
        case .idle, .failed:
            return newRelease(r)
        }
    }
}
