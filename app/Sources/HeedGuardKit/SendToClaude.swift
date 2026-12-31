import Foundation

/// "Send to Claude": one message with the finding and all
/// its locations, each with its path and its template command, built only
/// from the engine's structured fields, never from third-party free text.
/// Only the desktop app is sent to, and the link carries no folder:
/// the user picks it in Claude, so no folder is trusted for them.
public struct ClaudeSend: Sendable, Equatable {
    /// The message a link carries at most (the desktop app cuts it
    /// past 14,336; a shorter one can be read before sending).
    public static let linkMax = 4000
    /// Anthropic's team, which must sign the app that opens each link.
    public static let teamID = "Q6L2SF6YDW"

    public struct Place: Sendable, Equatable, Identifiable {
        public let id: Int
        /// Of each place when the row joins the packages of an advisory.
        let package: String?
        public let machine: String
        public let path: String?
        public let version: String?
        public let fixed: String?
        public let fixedMajor: Bool
        public let command: String?
        /// Why there is no command: codes, and arguments as inline code.
        let unavailableReasons: [FindingsDocument.Reason]?
        let noteReasons: [FindingsDocument.Reason]?
        /// What installs the version again once it is removed: Volta
        /// tools ("name version") and projects, as inline code.
        let pinTools: [String]
        let pinProjects: [String]
        /// A pnpm tool from before Volta ran pnpm.
        let pinLeftovers: [String]
        /// Version managers whose default version it is, with their file.
        let pinDefaults: [[String]]
        /// Virtual environments that run on this Python.
        let pinEnvs: [String]
        /// Packages inside the runtime, deleted with it.
        let pinPackages: [String]
    }

    public let finding: FindingsDocument.Finding
    /// The row it was sent from, when it joins several packages.
    let row: Row?
    var findings: [FindingsDocument.Finding] { row?.findings ?? [finding] }
    public let places: [Place]
    /// Test data, told apart: it is not to be fixed.
    public let testPlaces: [Place]
    /// What could go instead of being updated.
    let removals: [Removal]

    /// `FindingDetail.Removal` with what can be sent of it.
    struct Removal: Sendable, Equatable {
        let reasons: [FindingsDocument.Reason]
        /// As inline code; nil for one that is not shown.
        let paths: [String?]
        let command: String?

        /// Nothing of the shell's history is sent, not even a date.
        private static func withoutHistory(_ r: FindingsDocument.Reason) -> FindingsDocument.Reason {
            guard r.code == "unneeded_formula_used" || r.code == "unneeded_formula_unrun" else { return r }
            return FindingsDocument.Reason(code: "unneeded_formula", args: r.args.map { Array($0.prefix(1)) })
        }

        /// nil when its fact or its command cannot be sent: half of it
        /// would say something else.
        init?(_ r: FindingDetail.Removal) {
            guard let reasons = ClaudeSend.clean(r.unneeded.reasons?.map(Self.withoutHistory)), !reasons.isEmpty else { return nil }
            let command = r.command.flatMap { ClaudeSend.clean($0) }
            guard command != nil || r.command == nil else { return nil }
            self.reasons = reasons
            self.command = command
            paths = r.paths.map { ClaudeSend.clean($0).map { ClaudeSend.code(tildePath($0)) } }
        }
    }

    /// A malicious package's repo may bring config hostile to the agent:
    /// its context is only copied.
    public var copyOnly: Bool { finding.kind == "malicious" }

    public init(_ f: FindingsDocument.Finding) { self.init(f, row: nil, on: nil) }

    /// Every place of the row's finding or, when it joins several, theirs.
    public init(_ r: Row) { self.init(r.finding, row: r.also.isEmpty ? nil : r, on: r.also.isEmpty ? nil : r.machine) }

    /// Only the places on one machine, for a group.
    init(inGroup r: Row) { self.init(r.finding, row: r.also.isEmpty ? nil : r, on: r.machine) }

    private init(_ f: FindingsDocument.Finding, row: Row?, on machine: String?) {
        finding = f
        self.row = row
        func list(_ of: (FindingsDocument.Finding) -> [FindingsDocument.Location]) -> [Place] {
            (row?.findings ?? [f]).flatMap { f in of(f).map { (f, $0) } }.enumerated().map { i, p in
            let (f, l) = p
            let name = f.package.flatMap { ClaudeSend.name($0, f.ecosystem) }
            // A command has the name in it.
            let named = f.package == nil || name != nil
            return Place(id: i, package: row == nil ? nil : name, machine: l.machine, path: l.path.flatMap { ClaudeSend.clean($0) }, version: l.version.flatMap(ClaudeSend.version),
                  fixed: l.fixed.flatMap(ClaudeSend.version), fixedMajor: l.fixedMajor == true,
                  command: named ? l.command.flatMap { ClaudeSend.clean($0.text) } : nil,
                  unavailableReasons: l.command == nil ? ClaudeSend.clean(l.unavailableReasons) : nil,
                  noteReasons: ClaudeSend.clean(l.noteReasons),
                  pinTools: (l.pinnedBy ?? []).filter { $0.kind == "volta-tool" }.compactMap { p in
                      p.name.flatMap { ClaudeSend.name($0) }.map { ClaudeSend.code($0 + (p.version.flatMap(ClaudeSend.version).map { " " + $0 } ?? "")) }
                  },
                  pinProjects: (l.pinnedBy ?? []).filter { $0.kind == "volta-project" }.compactMap { ClaudeSend.clean($0.path).map { ClaudeSend.code(tildePath($0)) } },
                  pinLeftovers: (l.pinnedBy ?? []).filter { $0.kind == "volta-leftover" }.compactMap { p in
                      p.name.flatMap { ClaudeSend.name($0) }.map { ClaudeSend.code($0 + (p.version.flatMap(ClaudeSend.version).map { " " + $0 } ?? "")) }
                  },
                  pinDefaults: (l.pinnedBy ?? []).filter { $0.kind == "runtime-default" }.compactMap { p in
                      guard let name = p.name.flatMap({ ClaudeSend.name($0) }), let path = ClaudeSend.clean(p.path) else { return nil }
                      return [name, ClaudeSend.code(tildePath(path))]
                  },
                  pinEnvs: (l.pinnedBy ?? []).filter { $0.kind == "python-env" }.compactMap { ClaudeSend.clean($0.path).map { ClaudeSend.code(tildePath($0)) } },
                  pinPackages: (l.pinnedBy ?? []).filter { $0.kind == "runtime-package" }.compactMap { p in
                      p.name.flatMap { ClaudeSend.name($0) }.map { ClaudeSend.code($0 + (p.version.flatMap(ClaudeSend.version).map { " " + $0 } ?? "")) }
                  })
        } }
        places = list { $0.places(on: machine) + $0.pastPlaces(on: machine) }
        testPlaces = list { $0.testPlaces(on: machine) }
        let all = row?.findings ?? [f]
        let named = all.allSatisfy { f in f.package.map { ClaudeSend.name($0, f.ecosystem) != nil } ?? true }
        // Malware is removed, whether it is used or not.
        removals = named && f.kind != "malicious" ? FindingDetail.removals(all.flatMap { $0.places(on: machine) }).compactMap(Removal.init) : []
    }

    /// Reasons whose arguments, which hold names and paths, can be sent;
    /// nil when one is anomalous.
    static func clean(_ reasons: [FindingsDocument.Reason]?) -> [FindingsDocument.Reason]? {
        guard let reasons else { return nil }
        var out: [FindingsDocument.Reason] = []
        for r in reasons {
            let args = (r.args ?? []).compactMap { ClaudeSend.argument($0, of: r.code).map(ClaudeSend.code) }
            guard args.count == (r.args ?? []).count else { return nil }
            out.append(FindingsDocument.Reason(code: r.code, args: args))
        }
        return out
    }

    /// Inline code that a value cannot close: the fence is longer than any
    /// run of backticks in it (CommonMark), padded when it starts or ends
    /// with one.
    static func code(_ s: String) -> String {
        let fence = String(repeating: "`", count: longestRun(of: "`", in: s) + 1)
        let pad = s.hasPrefix("`") || s.hasSuffix("`") ? " " : ""
        return fence + pad + s + pad + fence
    }

    /// A shell code block, its fence longer than any run of backticks in it.
    static func block(_ s: String, indent: String) -> String {
        let fence = String(repeating: "`", count: max(3, longestRun(of: "`", in: s) + 1))
        return [fence + "sh", s, fence].map { indent + $0 }.joined(separator: "\n")
    }

    private static func longestRun(of c: Character, in s: String) -> Int {
        var best = 0, run = 0
        for ch in s { run = ch == c ? run + 1 : 0; best = Swift.max(best, run) }
        return best
    }

    /// Advisory IDs, those that matter first, at most five, and how many
    /// more there are; anomalous ones left out.
    var identifiers: (shown: [String], more: Int) {
        let ids = finding.identifiers.filter(ClaudeSend.advisoryIDs.passes)
        return (Array(ids.prefix(5)), Swift.max(0, ids.count - 5))
    }

    /// The link that opens a new session in the desktop app with the
    /// message written, not sent, and no folder.
    public static func url(message: String) -> URL? {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard let q = message.addingPercentEncoding(withAllowedCharacters: allowed) else { return nil }
        return URL(string: "claude://code/new?q=\(q)")
    }
}

/// "Send to Claude" for a group: the command of its site, if any, and
/// every finding of the group, with the same rules as one finding.
public struct ClaudeGroup: Sendable, Equatable {
    /// A site's command joins many: longer than any other field.
    static let commandMax = 20_000

    public let group: FindingGroup
    let sends: [ClaudeSend]
    /// Of the whole group, as its view says it.
    let removals: [ClaudeSend.Removal]

    public init(_ g: FindingGroup) {
        group = g
        let sends = (g.fixed + g.left).map { ClaudeSend(inGroup: $0) }
        self.sends = sends
        // None when one of its names cannot be sent, or is malware.
        removals = sends.allSatisfy { !$0.removals.isEmpty } ? [g.removal.flatMap(ClaudeSend.Removal.init)].compactMap { $0 } : []
    }

    /// As for one finding: the repo may be hostile to the agent.
    public var copyOnly: Bool { sends.contains { $0.copyOnly } }
}

/// What a message is about.
public enum ClaudeSubject: Sendable, Equatable {
    case finding(ClaudeSend)
    case group(ClaudeGroup)

    public var copyOnly: Bool {
        switch self {
        case .finding(let s): s.copyOnly
        case .group(let g): g.copyOnly
        }
    }

    /// Their IDs, for the log.
    public var findings: [String] {
        switch self {
        case .finding(let s): s.findings.map(\.id)
        case .group(let g): g.sends.flatMap { $0.findings.map(\.id) }
        }
    }
}

/// The message a link carries and what did not fit in it.
public struct ClaudeLink: Sendable, Equatable {
    public let text: String
    /// Locations, or findings of a group, left out.
    public let cut: Int
    /// Locations of a package's group left out.
    public var cutPlaces = 0
    /// The group's command did not fit either.
    public let withoutCommand: Bool
}

extension PanelText {
    public func claudePrompt(_ s: ClaudeSubject) -> String {
        switch s {
        case .finding(let f): claudePrompt(f)
        case .group(let g): groupMessage(g, max: nil).text
        }
    }

    public func claudeLink(_ s: ClaudeSubject) -> ClaudeLink {
        switch s {
        case .finding(let f):
            let m = claudeLink(f)
            return ClaudeLink(text: m.text, cut: m.cut, withoutCommand: false)
        case .group(let g): return groupMessage(g, max: ClaudeSend.linkMax)
        }
    }

    /// What the link leaves out, for the preview.
    public func claudeCut(_ s: ClaudeSubject, _ link: ClaudeLink) -> String? {
        var parts: [String] = []
        if link.withoutCommand { parts.append(l("claude.cut_command")) }
        if link.cutPlaces > 0 { parts.append(l("claude.cut", link.cutPlaces)) }
        if link.cut > 0 {
            if case .group = s { parts.append(l("claude.cut_findings", link.cut)) } else { parts.append(l("claude.cut", link.cut)) }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    /// The message of a package's group: each place once, whole, as in the
    /// message of one finding, and each finding with the numbers of its
    /// places. The same place is told apart when it is not the same for two
    /// findings (another fix, another reason).
    private func packageMessage(_ c: ClaudeGroup, max: Int?) -> ClaudeLink {
        var blocks: [String] = [], number: [String: Int] = [:]
        let items = c.sends.enumerated().map { i, s in
            let ns = s.places.map { p in
                let key = place(p, index: 0)
                if let n = number[key] { return n }
                blocks.append(place(p, index: blocks.count + 1) + "\n")
                number[key] = blocks.count
                return blocks.count
            }
            return groupHeading(s, index: i + 1) + "\n\n" + l("claude.at_places", ns.sorted().map(String.init).joined(separator: ", ")) + "\n"
        }
        let head = [l("claude.intro_package"), "", l("claude.locations", blocks.count), ""]
        let count = ["", l("claude.findings", items.count), ""]
        let tail = testData(c) + removal(c.removals, max: max) + ["", l("claude.ask_heading"), "", l("claude.ask_package")]
        /// Those that fit in `room`.
        func fit(_ all: [String], _ room: Int) -> [String] {
            var used = 0
            return Array(all.prefix { used += $0.count + 1; return used <= room })
        }
        var shownPlaces = blocks, shownItems = items
        // 240: the two lines that say what was left out.
        if let max, (head + blocks + count + items + tail).joined(separator: "\n").count > max {
            let room = max - 240 - (head + count + tail).joined(separator: "\n").count
            // The findings are short: half is theirs, and what one does not
            // use, the other's.
            let places = blocks.reduce(0) { $0 + $1.count + 1 }
            shownItems = fit(items, Swift.max(room / 2, room - places))
            shownPlaces = fit(blocks, room - shownItems.reduce(0) { $0 + $1.count + 1 })
        }
        let cut = items.count - shownItems.count, cutPlaces = blocks.count - shownPlaces.count
        if cutPlaces > 0 { shownPlaces.append(l("claude.more_locations", cutPlaces)) }
        if cut > 0 { shownItems.append(l("claude.more_findings", cut)) }
        var text = (head + shownPlaces + count + shownItems + tail).joined(separator: "\n")
        while text.contains("\n\n\n") { text = text.replacingOccurrences(of: "\n\n\n", with: "\n\n") }
        return ClaudeLink(text: text, cut: cut, cutPlaces: cutPlaces, withoutCommand: false)
    }

    /// The test data of a group, each place once, as for one finding.
    private func testData(_ c: ClaudeGroup) -> [String] {
        var seen = Set<String>()
        let all = c.sends.flatMap(\.testPlaces).map(whereIs).filter { seen.insert($0).inserted }
        guard !all.isEmpty else { return [] }
        return ["", l("claude.test_data", all.count), ""] + all.prefix(5).map { "- " + $0 } + (all.count > 5 ? ["- …"] : [])
    }

    func groupMessage(_ c: ClaudeGroup, max: Int?) -> ClaudeLink {
        let g = c.group
        guard let s = g.site else { return packageMessage(c, max: max) }
        var head = [c.copyOnly ? l("claude.intro_malicious") : l("claude.intro_group"), ""]
        var site = ClaudeSend.clean(s.path).map { ClaudeSend.code(tildePath($0)) } ?? l("claude.path_hidden")
        if g.machine != "local" { site = l("claude.on_server", site, ClaudeSend.machine(g.machine).map(ClaudeSend.code) ?? "?") }
        head += ["- " + l("claude.site", site), ""]
        // What it covers is said with the command, before the findings.
        let name = ClaudeSend.clean(s.name).map(ClaudeSend.code) ?? "?"
        var command: [String] = []
        let named = c.sends.flatMap(\.findings).allSatisfy { f in f.package.map { ClaudeSend.name($0, f.ecosystem) != nil } ?? true }
        if named, let text = g.command.flatMap({ ClaudeSend.clean($0, max: ClaudeGroup.commandMax) }) {
            command = [l("claude.group_command", g.fixed.count, g.rows.count), "", ClaudeSend.block(text, indent: ""), ""]
            if g.more > 0 { command += [l("claude.group_more", g.more, name), ""] }
        }
        // A heading of its own: after the last place it would read as
        // part of it.
        let tail = testData(c) + removal(c.removals, max: max) + ["", l("claude.ask_heading"), "", c.copyOnly ? l("claude.ask_malicious") : l("claude.ask_group")]
        let count = [l("claude.findings", c.sends.count), ""]
        var withoutCommand = false
        func size(_ ls: [String]) -> Int { ls.joined(separator: "\n").count + 1 }
        // Half of a link at most is command: the findings matter too.
        if let max, size(command) > max / 2 {
            command = [l("claude.command_left_out"), ""]
            withoutCommand = true
        }
        var used = size(head + command + count + tail)
        var body: [String] = []
        var cut = 0
        var said = Set<String>()
        for (i, s) in c.sends.enumerated() {
            let item = groupItem(s, index: i + 1, covered: i < g.fixed.count, said: &said)
            if let max, used + item.count + 1 > max - 120 {
                cut = c.sends.count - i
                break
            }
            body.append(item)
            used += item.count + 1
        }
        if cut > 0 { body.append(l("claude.more_findings", cut)) }
        var text = (head + command + count + body + tail).joined(separator: "\n")
        while text.contains("\n\n\n") { text = text.replacingOccurrences(of: "\n\n\n", with: "\n\n") }
        return ClaudeLink(text: text, cut: cut, withoutCommand: withoutCommand)
    }

    /// Its package, or those the row joins, as inline code, or that one
    /// is not shown.
    private func names(_ s: ClaudeSend) -> String? {
        let names = s.findings.compactMap { f in
            (f.package ?? f.check).map { ClaudeSend.name($0, f.ecosystem).map(ClaudeSend.code) ?? l("claude.name_hidden") }
        }
        return names.isEmpty ? nil : names.joined(separator: ", ")
    }

    private func ids(_ s: ClaudeSend) -> String { s.findings.map { ClaudeSend.code($0.id) }.joined(separator: ", ") }

    /// "CVE-…, GHSA-… and 264 more".
    private func identifiers(_ s: ClaudeSend) -> String {
        let ids = s.identifiers
        let shown = ids.shown.joined(separator: ", ")
        return ids.more == 0 ? shown : l("claude.more_ids", shown, ids.more)
    }

    /// A finding of a group: what and its advisories.
    private func groupHeading(_ s: ClaudeSend, index: Int) -> String {
        let f = s.finding
        let name = [f.ecosystem.flatMap(ClaudeSend.ecosystem), names(s)]
            .compactMap { $0 }.joined(separator: " ")
        var what = [name, identifiers(s)].filter { !$0.isEmpty }
        if let sv = f.severity?.text, ["CRITICAL", "HIGH", "MODERATE", "LOW"].contains(sv) { what.append(l("severity.\(sv)")) }
        what.append(ids(s))
        // A heading, not a numbered list: nothing is indented, so the
        // code blocks need no spaces before their fences.
        return "### \(index). " + what.joined(separator: " · ")
    }

    /// The same with its places and their versions, and what each place has
    /// to know, `said` once in the message; its own command only when the
    /// group's leaves it.
    private func groupItem(_ s: ClaudeSend, index: Int, covered: Bool, said: inout Set<String>) -> String {
        var lines = [groupHeading(s, index: index), ""]
        for p in s.places {
            lines.append("- " + whereIs(p))
            if let note = note(p.noteReasons, or: nil) { lines += ["", fromHeedGuard(note), ""] }
            for pin in (before(p) + after(p)) where said.insert(whereIs(p) + pin).inserted { lines += ["", fromHeedGuard(pin), ""] }
            guard !covered else { continue }
            if let cmd = p.command {
                lines += ["", ClaudeSend.block(cmd, indent: ""), ""]
            } else if let why = why(p.unavailableReasons) {
                lines += ["", fromHeedGuard(why), ""]
            }
        }
        if !covered { lines += ["", l("claude.not_covered")] }
        lines.append("")
        return lines.joined(separator: "\n")
    }
}

extension PanelText {
    /// The whole message, every place with its command: "Copy prompt".
    public func claudePrompt(_ s: ClaudeSend) -> String {
        claudeMessage(s, max: nil).text
    }

    /// The message a link carries: the places while they fit in
    /// `ClaudeSend.linkMax`. `cut` says how many were left out.
    public func claudeLink(_ s: ClaudeSend) -> (text: String, cut: Int) {
        claudeMessage(s, max: ClaudeSend.linkMax)
    }

    func claudeMessage(_ s: ClaudeSend, max: Int?) -> (text: String, cut: Int) {
        let f = s.finding
        let malicious = f.kind == "malicious"
        var head: [String] = [malicious ? l("claude.intro_malicious") : l("claude.intro"), ""]
        // Markdown: a list of fields, names and versions as code.
        var fields = [l("claude.finding", ids(s))]
        let eco = f.ecosystem.flatMap(ClaudeSend.ecosystem)
        if let name = names(s) {
            fields.append(l("claude.package", ([eco].compactMap { $0 } + [name]).joined(separator: " ")))
        }
        // The title is not code: it goes only if all it is made of can.
        if titled(s), let what = ClaudeSend.clean(s.row.map(title) ?? title(f)) { fields.append(l("claude.what", what)) }
        let ids = identifiers(s)
        if !ids.isEmpty { fields.append(l("claude.advisory", ids)) }
        if let p = f.locations.first(where: { $0.namedVersions?.isEmpty == false }),
           (p.namedVersions ?? []).allSatisfy(ClaudeSend.versions.passes), let names = ClaudeSend.clean(namedVersions(p)), let v = p.version.flatMap(ClaudeSend.version) {
            fields.append(l("claude.unnamed", ClaudeSend.code(names), ClaudeSend.code(v)))
        }
        if let sv = f.severity?.text, ["CRITICAL", "HIGH", "MODERATE", "LOW"].contains(sv) {
            fields.append(l("claude.severity", l("severity.\(sv)")))
        }
        if f.fix?.status == "available" {
            switch FixedVersion(f.places(), of: f.fix) {
            case .one(let v):
                if let v = ClaudeSend.version(v) { fields.append(l("claude.fixed_in", ClaudeSend.code(v))) }
            case .varies: fields.append(l("claude.fixed_varies"))
            case .none: break
            }
        }
        head += fields.map { "- " + $0 } + [""]
        let order = s.places
        var tail: [String] = []
        if !s.testPlaces.isEmpty {
            // Few: they are context, and a link has little room.
            tail += ["", l("claude.test_data", s.testPlaces.count), ""]
            tail += s.testPlaces.prefix(5).map { "- " + whereIs($0) }
            if s.testPlaces.count > 5 { tail.append("- …") }
        }
        tail += removal(s.removals, max: max)
        tail += ["", l("claude.ask_heading"), "", f.past ? l("claude.ask_malicious_past") : malicious ? l("claude.ask_malicious") : l("claude.ask")]
        var body: [String] = []
        var used = 0
        var cut = 0
        let fixed = (head + [l("claude.locations", s.places.count), ""] + tail).joined(separator: "\n").count
        for (i, p) in order.enumerated() {
            let block = place(p, index: i + 1) + "\n"
            if let m = max, fixed + used + block.count + 1 > m - 120 {
                cut = order.count - i
                break
            }
            body.append(block)
            used += block.count + 1
        }
        var lines = head + [l("claude.locations", s.places.count), ""] + body
        if cut > 0 { lines.append(l("claude.more_locations", cut)) }
        lines += tail
        var text = lines.joined(separator: "\n")
        while text.contains("\n\n\n") { text = text.replacingOccurrences(of: "\n\n\n", with: "\n\n") }
        if let m = max, text.count > m { text = String(text.prefix(m - 1)) + "…" }
        return (text, cut)
    }

    /// What HeedGuard thinks is not used, apart from the fix, for Claude to
    /// check. Without a command, a repo, it is not asked to remove anything.
    /// In a link, those that fit in a quarter of it.
    private func removal(_ all: [ClaudeSend.Removal], max: Int?) -> [String] {
        var used = 0
        var shown: [String] = []
        for r in all {
            guard let fact = claudeFact(r.reasons) else { continue }
            let where_ = PanelText.few(r.paths.map { $0 ?? l("claude.path_hidden") }).map { "- " + $0 }
            let item = (where_.isEmpty ? [] : where_ + [""]) + [fact, ""] + (r.command.map { [l("claude.unneeded_command"), "", ClaudeSend.block($0, indent: ""), ""] } ?? [])
            let text = item.joined(separator: "\n")
            used += text.count + 1
            if let max, used > max / 4 {
                if !shown.isEmpty { shown += ["…", ""] }
                break
            }
            shown.append(text)
        }
        return shown.isEmpty ? [] : ["", l("claude.unneeded"), ""] + shown + [all.contains { $0.command != nil } ? l("claude.ask_unneeded") : l("claude.ask_idle")]
    }

    /// A sentence of the panel, which speaks to the user: Claude has to know
    /// that HeedGuard says it.
    private func fromHeedGuard(_ s: String) -> String { l("claude.note", s) }

    private func titled(_ s: ClaudeSend) -> Bool {
        s.findings.allSatisfy { f in
            let names = [f.package, f.check].compactMap { $0 }
            let versions = f.locations.compactMap(\.version) + [f.support?.line].compactMap { $0 }
            return names.allSatisfy { ClaudeSend.name($0, $0 == f.package ? f.ecosystem : nil) != nil }
                && versions.allSatisfy { ClaudeSend.version($0) != nil }
                && f.identifiers.allSatisfy(ClaudeSend.advisoryIDs.passes)
        }
    }

    private func place(_ p: ClaudeSend.Place, index: Int) -> String {
        // A heading, not a numbered list: nothing is indented, so the
        // code block needs no spaces before its fences, which some
        // renderers do not take.
        var s = "### \(index). \(whereIs(p))"
        for t in before(p) { s += "\n\n" + fromHeedGuard(t) }
        if let c = p.command { s += "\n\n" + ClaudeSend.block(c, indent: "") }
        if p.command == nil, let why = why(p.unavailableReasons) { s += "\n\n" + fromHeedGuard(why) }
        if let note = note(p.noteReasons, or: nil) { s += "\n\n" + fromHeedGuard(note) }
        for t in after(p) { s += "\n\n" + fromHeedGuard(t) }
        return s
    }

    /// Before its command: a project that pins the version brings it back.
    private func before(_ p: ClaudeSend.Place) -> [String] {
        p.command != nil && !p.pinProjects.isEmpty ? [l("pins.projects_first", list(p.pinProjects))] : []
    }

    /// After it. Without a folder, these say where to look.
    private func after(_ p: ClaudeSend.Place) -> [String] {
        var out: [String] = []
        if !p.pinTools.isEmpty { out.append(p.command == nil ? l("pins.tools_manual", list(p.pinTools)) : l("pins.tools", list(p.pinTools))) }
        if p.command == nil, !p.pinProjects.isEmpty { out.append(l("pins.projects", list(p.pinProjects))) }
        if !p.pinLeftovers.isEmpty { out.append(p.command == nil ? l("pins.leftover_manual", list(p.pinLeftovers)) : l("pins.leftover", list(p.pinLeftovers))) }
        if !p.pinEnvs.isEmpty { out.append(l("pins.envs", list(p.pinEnvs))) }
        if !p.pinPackages.isEmpty { out.append(l("pins.packages", list(PanelText.few(p.pinPackages)))) }
        return out + p.pinDefaults.map { l("pins.default", $0[0], $0[1]) }
    }

    /// A place's path, server and versions.
    private func whereIs(_ p: ClaudeSend.Place) -> String {
        var where_ = p.path.map { ClaudeSend.code(tildePath($0)) } ?? l("claude.path_hidden")
        if let n = p.package { where_ = ClaudeSend.code(n) + " · " + where_ }
        if p.machine != "local" { where_ = l("claude.on_server", where_, ClaudeSend.machine(p.machine).map(ClaudeSend.code) ?? "?") }
        if let v = p.version {
            let fix = p.fixed.map { " → \($0)" + (p.fixedMajor ? ", " + l("location.major") : "") } ?? ""
            where_ += " (\(v)\(fix))"
        }
        return where_
    }
}
