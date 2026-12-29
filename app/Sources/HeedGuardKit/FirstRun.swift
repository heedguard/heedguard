import Foundation

/// The first run: a welcome that says what
/// HeedGuard does and installs its LaunchAgent, one screen per permission
/// before the system asks for it, then the first scan.
public enum FirstRun {
    /// The user default set once the first run is through.
    public static let doneKey = "firstRunDone"

    public enum Step: Int, CaseIterable, Sendable {
        case welcome, folders, notifications, scanning
    }
}

/// A path under the home folder as `~/…`, the way the interface shows it.
public func tildePath(_ path: String, home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> String {
    var h = home
    while h.count > 1, h.hasSuffix("/") { h.removeLast() }
    if path == h { return "~" }
    if path.hasPrefix(h + "/") { return "~" + path.dropFirst(h.count) }
    return path
}

/// What uninstalling can delete: the engine's data, caches and logs
/// (the cask's `zap` takes the app's preferences too). Never anything else.
public enum HeedGuardData {
    public static func folders(home: URL = FileManager.default.homeDirectoryForCurrentUser) -> [URL] {
        ["Library/Application Support/HeedGuard", "Library/Caches/HeedGuard", "Library/Logs/HeedGuard"]
            .map { home.appendingPathComponent($0, isDirectory: true) }
    }

    /// What Homebrew said the last time the app updated itself.
    public static var upgradeLog: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/HeedGuard/upgrade.log")
    }
}
