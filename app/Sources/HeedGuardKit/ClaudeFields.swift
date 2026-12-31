import Foundation

/// The allow-lists of what goes to Claude. Package names, versions and
/// folders are written by third parties, and in a message to an agent a
/// "name" that is a sentence would read as an instruction. Each field has
/// the characters and the length its values have, by ecosystem; what does
/// not fit is not sent. A name of allowed characters can still spell words:
/// the message has them as code, and nothing here makes them trusted.
extension ClaudeSend {
    /// ASCII letters and digits, some others and a longest length.
    struct Allowed: Sendable {
        let others: String
        let max: Int

        func passes(_ s: String) -> Bool {
            !s.isEmpty && s.unicodeScalars.count <= max && s.unicodeScalars.allSatisfy { u in
                u.isASCII && (u.properties.isAlphabetic || ("0"..."9").contains(u) || others.unicodeScalars.contains(u))
            }
        }
    }

    /// By ecosystem as the engine writes it, without its release
    /// ("Ubuntu:noble").
    static let names: [String: Allowed] = [
        "npm": Allowed(others: "@/._~-", max: 214),
        "PyPI": Allowed(others: "._-", max: 200),
        "Go": Allowed(others: "/._~-", max: 255),
        "crates.io": Allowed(others: "_-", max: 64),
        "RubyGems": Allowed(others: "._-", max: 100),
        "Homebrew": Allowed(others: "/@+._-", max: 200),
        "Homebrew-cask": Allowed(others: "/@+._-", max: 200),
        "VSCode": Allowed(others: "._-", max: 228),
        "VSMarketplace": Allowed(others: "._-", max: 228),
    ]
    /// Distribution packages, runtimes, apps by bundle ID, posture checks
    /// and ecosystems this app does not know.
    static let otherName = Allowed(others: "@/+._~:-", max: 214)
    static let versions = Allowed(others: "._+:~!,^-", max: 128)
    static let ecosystems = Allowed(others: " ._:-", max: 40)
    static let advisoryIDs = Allowed(others: "._:@+-", max: 64)
    /// An SSH alias or user@host:port.
    static let machines = Allowed(others: "@._:[]%-", max: 255)

    static func name(_ s: String, _ ecosystem: String? = nil) -> String? {
        let eco = ecosystem.map { String($0.prefix { $0 != ":" }) } ?? ""
        return (names[eco] ?? otherName).passes(s) ? s : nil
    }

    static func version(_ s: String) -> String? { versions.passes(s) ? s : nil }
    static func ecosystem(_ s: String) -> String? { ecosystems.passes(s) ? s : nil }
    static func machine(_ s: String) -> String? { machines.passes(s) ? s : nil }

    /// Reasons whose arguments are package names, lists of them and
    /// versions, taken from a lockfile.
    static let packageReasons: Set<String> = [
        "cargo_incompatible", "gem_ruby_unknown", "gemfile_limits", "gemfile_may_block", "idle_repo", "malicious_via",
        "npm6_regenerate", "nvm_install", "nvm_uninstall", "range", "range_parent", "required_by", "s6_pending_for", "ubuntu_pro",
        "unneeded_formula", "unneeded_node", "unneeded_node_newer",
    ]

    /// An argument of a reason. In a list each one is a name or a version,
    /// a name maybe with what a Gemfile asks of it: "tzinfo (~> 1.2)".
    static func argument(_ s: String, of code: String) -> String? {
        guard packageReasons.contains(code) else { return clean(s) }
        let list = /[A-Za-z0-9@\/+._~:!^\-]+( \([<>=!~]{0,2} ?[0-9][A-Za-z0-9.\-]*(, [<>=!~]{0,2} ?[0-9][A-Za-z0-9.\-]*)*\))?/
        var rest = Substring(s)
        guard clean(s) != nil else { return nil }
        while let m = rest.prefixMatch(of: list) {
            rest = rest[m.range.upperBound...]
            if rest.isEmpty { return s }
            guard rest.hasPrefix(", ") else { return nil }
            rest = rest.dropFirst(2)
        }
        return nil
    }

    /// Paths, commands and what the engine words, which can be in any
    /// language: letters, digits, punctuation and symbols of any script and
    /// the plain space. Out are control and bidirectional characters, the
    /// ones that are not seen, other spaces and line breaks.
    static func clean(_ s: String, max: Int = 300) -> String? {
        let ok = s.unicodeScalars.allSatisfy { u in
            if u.properties.isDefaultIgnorableCodePoint { return false }
            switch u.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned: return false
            case .spaceSeparator: return u == " "
            default: return true
            }
        }
        return !s.isEmpty && ok && s.count <= max && s.unicodeScalars.count <= max * 4 ? s : nil
    }
}
