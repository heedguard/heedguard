import Foundation

extension PanelText {
    /// A sentence of the engine in the app's language: the text of each of
    /// its codes, or the engine's English when there is none, when a code is
    /// newer than the app or when arguments are missing. Arguments
    /// are outside data: they are put in as they are, never as a format.
    func sentence(_ reasons: [FindingsDocument.Reason]?, or english: String?) -> String {
        let said = (reasons ?? []).map(say)
        guard !said.isEmpty, !said.contains(nil) else { return english ?? "" }
        return said.compactMap { $0 }.joined(separator: "; ")
    }

    /// The codes that are what to do, not why there is no command,
    /// and whether they name the version that fixes it.
    static let instructions: [String: Bool] = [
        "update_macos": true, "update_safari": true, "update_app": true,
        "gem_ruby_unknown": true, "go_installer": true, "go_stdlib_binary": true, "go_toolchain": true,
        "nvm_install": true, "running_kernel": true, "ubuntu_pro": true, "unknown_manager": true,
        "gemfile_limits": true, "npm6_regenerate": true, "volta_steps": true, "python_envs": true, "runtime_packages": true,
        "folder_moved": false, "go_binary": false, "go_stdlib": false, "mcp_remove": false,
        "nvm_uninstall": false, "outside_project": false, "python_env": false, "unknown_editor": false,
        "workspace_run": false,
        "malicious_past": false, "malicious_project": false, "malicious_relation": false, "malicious_transitive": false,
        "malicious_via": false, "malicious_where": false,
    ]

    /// What to do, when the reason there is no command is that and the app
    /// can say it in full.
    func instruction(_ reasons: [FindingsDocument.Reason]?) -> (text: String, saysVersion: Bool)? {
        guard let reasons, reasons.count == 1, let saysVersion = Self.instructions[reasons[0].code],
              let text = say(reasons[0]) else { return nil }
        return (text, saysVersion)
    }

    /// A location's line in the detail: nil when the detail's own line has
    /// already said what to do, the same for every location.
    public func unavailable(_ loc: FindingDetail.Location, in d: FindingDetail) -> String? {
        if saysReason(d.row), instruction(loc.unavailableReasons) != nil,
           d.locations.allSatisfy({ $0.unavailableReasons == d.row.unavailableReasons }),
           loc.unavailableReasons == d.row.unavailableReasons { return nil }
        return unavailable(loc)
    }

    /// What to do where there is no command, or why there is none. A
    /// posture rule says what to change and, in brackets, what failed.
    public func unavailable(_ loc: FindingDetail.Location) -> String? {
        guard let english = loc.commandUnavailable else { return nil }
        return why(loc.unavailableReasons) ?? l("detail.no_command", english)
    }

    /// What may stop a location's command without it saying so.
    public func note(_ loc: FindingDetail.Location) -> String? { note(loc.noteReasons, or: loc.commandNote) }

    /// The same for a group's command, each once.
    public func notes(_ g: SiteGroup) -> [String] {
        var out: [String] = []
        for l in g.fixed.flatMap({ $0.finding.places(on: $0.machine) }) {
            if let n = note(l.noteReasons, or: l.commandNote), !out.contains(n) { out.append(n) }
        }
        return out
    }

    func note(_ reasons: [FindingsDocument.Reason]?, or english: String?) -> String? {
        let s = sentence(reasons, or: english)
        return s.isEmpty ? nil : s.prefix(1).uppercased() + s.dropFirst() + "."
    }

    /// The same from the codes alone; nil without them or with one newer
    /// than the app.
    func why(_ reasons: [FindingsDocument.Reason]?) -> String? {
        if let i = instruction(reasons) { return i.text.prefix(1).uppercased() + i.text.dropFirst() }
        guard let reasons, let first = reasons.first else { return nil }
        let said = reasons.compactMap(say)
        guard said.count == reasons.count else { return nil }
        guard first.code.hasPrefix("fix_"), first.code != "fix_not_comparable" else {
            return l("detail.no_command", said.joined(separator: "; "))
        }
        let text = said[0].prefix(1).uppercased() + said[0].dropFirst()
        return said.count == 1 ? text : text + " (" + said.dropFirst().joined(separator: "; ") + ")"
    }

    private func say(_ r: FindingsDocument.Reason) -> String? {
        let key = "why.\(r.code)"
        let text = l(key)
        guard text != key else { return nil }
        var out = "", rest = text[...]
        while let m = rest.firstMatch(of: /%([1-9])\$@/) {
            guard let n = Int(m.1), let args = r.args, n <= args.count else { return nil }
            out += rest[..<m.range.lowerBound] + args[n - 1]
            rest = rest[m.range.upperBound...]
        }
        return out + rest
    }
}
