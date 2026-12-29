/// The version of the app that is running, as its release names it.
public enum AppVersion {
    /// `CFBundleShortVersionString` only takes X.Y.Z, so every beta of a
    /// version says the same there. tools/bundle.sh writes the whole version
    /// under a key of our own. Nil outside a bundle.
    public static func full(_ info: [String: Any]?) -> String? {
        for key in ["HeedGuardVersion", "CFBundleShortVersionString"] {
            if let v = info?[key] as? String, !v.isEmpty { return v }
        }
        return nil
    }
}
