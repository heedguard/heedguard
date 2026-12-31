import Foundation

extension PanelText {
    /// A sentence of the engine in the app's language: the text of each of
    /// its codes, or the engine's English when there is none, when a code is
    /// newer than the app or when arguments are missing. Arguments
    /// are outside data: they are put in as they are, never as a format.
    func sentence(_ reasons: [FindingsDocument.Reason]?, or english: String?) -> String {
        let said = (reasons ?? []).map { say($0) }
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
        "formula_kept": true, "folder_moved": false, "go_binary": false, "go_stdlib": false, "mcp_remove": false,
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

    /// The fixes of posture rules that are a whole command, to copy as it is.
    /// Fixed texts of the catalog, without arguments.
    static let commands: Set<String> = ["fix_s1_apt", "fix_s1_dnf", "fix_s4_ufw"]

    /// What to run in a location: the engine's command, or the one a posture
    /// rule's fix is.
    public func command(_ loc: FindingDetail.Location) -> String? {
        if let c = loc.command { return c }
        guard let r = loc.unavailableReasons?.first, Self.commands.contains(r.code) else { return nil }
        return say(r)
    }

    /// "Run it on web-01", over the locations of a server with something to
    /// run: an instruction, such as a setting to change, is not run.
    public func commandLabel(_ d: FindingDetail) -> String? {
        d.locations.contains { command($0) != nil } ? commandLabel(d.row) : nil
    }

    /// What to do where there is no command, or why there is none. A
    /// posture rule says what to change and, in brackets, what failed; only
    /// what failed when what to change is a command.
    public func unavailable(_ loc: FindingDetail.Location) -> String? {
        guard let english = loc.commandUnavailable else { return nil }
        if command(loc) != nil {
            let failed = (loc.unavailableReasons ?? []).dropFirst()
            return failed.isEmpty ? nil : Self.capitalized(sentence(Array(failed), or: nil))
        }
        return why(loc.unavailableReasons) ?? l("detail.no_command", english)
    }

    /// What may stop a location's command without it saying so.
    public func note(_ loc: FindingDetail.Location) -> String? { note(loc.noteReasons, or: loc.commandNote) }

    /// The same for a group's command, each once.
    public func notes(_ g: FindingGroup) -> [String] {
        var out: [String] = []
        for l in g.fixed.flatMap({ r in r.findings.flatMap { $0.places(on: r.machine) } }) {
            if let n = note(l.noteReasons, or: l.commandNote), !out.contains(n) { out.append(n) }
        }
        return out
    }

    func note(_ reasons: [FindingsDocument.Reason]?, or english: String?) -> String? {
        let s = sentence(reasons, or: english)
        return s.isEmpty ? nil : Self.capitalized(s) + "."
    }

    /// The same from the codes alone; nil without them or with one newer
    /// than the app.
    func why(_ reasons: [FindingsDocument.Reason]?) -> String? {
        if let i = instruction(reasons) { return Self.capitalized(i.text) }
        guard let reasons, let first = reasons.first else { return nil }
        let said = reasons.compactMap { say($0) }
        guard said.count == reasons.count else { return nil }
        guard first.code.hasPrefix("fix_"), first.code != "fix_not_comparable" else {
            return l("detail.no_command", said.joined(separator: "; "))
        }
        let text = Self.capitalized(said[0])
        return said.count == 1 ? text : text + " (" + said.dropFirst().joined(separator: "; ") + ")"
    }

    /// A sentence with its first letter in upper case, unless it starts with
    /// something to type as it is: a command, a setting or a package.
    static func capitalized(_ s: String) -> String {
        let word = s.prefix { !$0.isWhitespace }
        if word == "sudo" || word.contains(where: { ".-_/".contains($0) }) || word.dropFirst().contains(where: \.isUppercase) { return s }
        return s.prefix(1).uppercased() + s.dropFirst()
    }

    /// Why HeedGuard thinks something is not used, told to Claude: the
    /// panel's sentence is for the user. nil with a code newer than the app.
    func claudeFact(_ reasons: [FindingsDocument.Reason]) -> String? {
        let said = reasons.compactMap { say($0, in: "claude.unused") }
        return said.isEmpty || said.count != reasons.count ? nil : said.joined(separator: " ")
    }

    private func say(_ r: FindingsDocument.Reason, in table: String = "why") -> String? {
        let key = "\(table).\(r.code)"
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
