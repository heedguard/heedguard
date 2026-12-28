import Foundation

/// What macOS keeps HeedGuard from doing, as a note at the top of the panel.
/// One at a time, the one that hides the most first: nothing scans on its
/// own, a folder of home cannot be read, an urgent is not notified. A note
/// changes neither the icon nor the verdict, and notifies nothing.
public enum PermissionNote: Equatable, Sendable {
    /// Why nothing scans on its own. It cannot be turned off.
    case background(String)
    /// The protected folders that cannot be read, by name.
    case folders([String])
    case notifications

    /// The folders of home macOS protects: reading them asks the user.
    public static let protectedFolders = ["Desktop", "Documents", "Downloads"]

    /// The protected folders the last scan could not read. Only whole ones,
    /// not a folder inside; one the user excluded is not even tried. Nil when
    /// no scan says.
    public static func denied(_ doc: FindingsDocument?, home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> [String]? {
        guard let doc else { return nil }
        let paths = Set(doc.notVerifiable.filter { $0.machine == "local" && $0.check == "folder" && $0.reason == "not_permitted" }.compactMap(\.detail))
        return protectedFolders.filter { paths.contains(home + "/" + $0) }
    }

    /// The note to show. `silenced` has the `ids` of those the user does not
    /// want to see again.
    public static func current(background: String?, folders: [String], notificationsDenied: Bool, silenced: Set<String>) -> PermissionNote? {
        if let background { return .background(background) }
        let left = folders.filter { !silenced.contains(folderID($0)) }
        if !left.isEmpty { return .folders(left) }
        return notificationsDenied && !silenced.contains(notificationsID) ? .notifications : nil
    }

    /// What "Do not warn again" silences: each folder on its own.
    public var ids: [String] {
        switch self {
        case .background: []
        case .folders(let names): names.map(Self.folderID)
        case .notifications: [Self.notificationsID]
        }
    }

    /// What stays silenced: once a permission is back, losing it again warns
    /// again. Nil is not known, and changes nothing.
    public static func standing(_ silenced: Set<String>, folders: [String]?, notificationsDenied: Bool?) -> Set<String> {
        silenced.filter { id in
            if id == notificationsID { return notificationsDenied ?? true }
            return folders.map { $0.contains { folderID($0) == id } } ?? true
        }
    }

    private static let notificationsID = "notifications"
    private static func folderID(_ name: String) -> String { "folder/" + name }

    /// Its SF Symbol, in macOS 13 too.
    public var symbol: String {
        switch self {
        case .background: "pause.circle.fill"
        case .folders: "folder.fill"
        case .notifications: "bell.slash.fill"
        }
    }

    /// Where System Settings changes it; login items have their own call.
    public func settings(bundleID: String?) -> URL? {
        switch self {
        case .background: nil
        case .folders: URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders")
        case .notifications:
            URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension" + (bundleID.map { "?id=" + $0 } ?? ""))
        }
    }
}

extension PanelText {
    /// A note's title, what is lost, and the button that opens its settings.
    public func permission(_ n: PermissionNote) -> (title: String, detail: String, open: String) {
        switch n {
        case .background(let why): (l("permission.background"), why, l("firstrun.open_login_items"))
        case .folders(let names): (l("permission.folders", list(names.map(folderName))), l("permission.folders_detail"), l("permission.open_folders"))
        case .notifications: (l("permission.notifications"), l("permission.notifications_detail"), l("permission.open_notifications"))
        }
    }

    /// A protected folder as Finder calls it.
    private func folderName(_ name: String) -> String {
        switch name {
        case "Desktop": l("folder.desktop")
        case "Documents": l("folder.documents")
        case "Downloads": l("folder.downloads")
        default: name
        }
    }
}
