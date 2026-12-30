import Foundation

/// The app's strings, from the String Catalog in this package
/// (English and Spanish from the first day). No interface string lives in
/// code: the UI asks for keys.
public struct L10n: Sendable {
    let bundle: Bundle
    public let locale: Locale

    /// The user's language, as macOS picks it from the bundle. Dates and
    /// numbers follow the same language, so a line never mixes two.
    public static var system: L10n {
        L10n(bundle: .module, locale: locale(for: Bundle.module.preferredLocalizations.first ?? "en", current: .current))
    }

    /// The user's own locale when it speaks the chosen language, else that
    /// language alone.
    static func locale(for language: String, current: Locale) -> Locale {
        current.language.languageCode?.identifier == language ? current : Locale(identifier: language)
    }

    /// A given language, for tests and previews. Unknown languages fall
    /// back to English, the development language.
    public init(language: String) {
        let path = Bundle.module.path(forResource: language, ofType: "lproj")
            ?? Bundle.module.path(forResource: "en", ofType: "lproj")
        bundle = path.flatMap(Bundle.init(path:)) ?? .module
        locale = Locale(identifier: language)
    }

    init(bundle: Bundle, locale: Locale) {
        self.bundle = bundle
        self.locale = locale
    }

    /// The string for a key. A missing key returns the key itself, which
    /// the catalog test catches.
    public func callAsFunction(_ key: String, _ args: CVarArg...) -> String {
        let format = bundle.localizedString(forKey: key, value: nil, table: nil)
        return args.isEmpty ? format : String(format: format, locale: locale, arguments: args)
    }

    /// Every key of the catalog, for the tests.
    static func catalogKeys() throws -> [String] {
        guard let url = Bundle.module.url(forResource: "Localizable", withExtension: "xcstrings") else { return [] }
        struct Catalog: Decodable { let strings: [String: AnyDecodable] }
        struct AnyDecodable: Decodable {}
        return try JSONDecoder().decode(Catalog.self, from: Data(contentsOf: url)).strings.keys.sorted()
    }
}

/// The panel in words. Every text the panel shows comes from here, so the
/// tests read what the user reads.
public struct PanelText: Sendable {
    public let l: L10n

    public init(_ l: L10n) { self.l = l }

    /// The first line of the panel, the icon's tooltip and its accessible
    /// label: always the verdict in words.
    public func verdict(_ p: Panel, now: Date) -> String {
        var text = verdict(p)
        if let since = p.staleSince {
            text += " " + l("verdict.stale", relative(since, now: now))
        }
        return text
    }

    /// The verdict alone: how old the data is has its own rows in the panel.
    func verdict(_ p: Panel) -> String {
        switch p.verdict {
        case .firstScan:
            return l("verdict.first_scan")
        case .nothingAffects:
            return l("verdict.nothing_affects")
        case .nothingPending:
            return l("verdict.nothing_pending")
        case .attention(let u, let w):
            let parts = [u > 0 ? l("count.urgent", u) : nil, w > 0 ? l("count.warning", w) : nil].compactMap { $0 }
            return parts.count == 2 ? l("verdict.pair", parts[0], parts[1]) : l("verdict.one", parts[0])
        }
    }

    /// The line under the verdict of the first run: last scan, packages, machines, and what
    /// is not verifiable, muted or accepted, always when there is any.
    public func summary(_ p: Panel, now: Date) -> String {
        let s = p.summary
        var parts = [s.lastScan.map { l("summary.last_scan", relative($0, now: now)) } ?? l("summary.never")]
        if s.lastScan != nil {
            parts.append(l("count.packages", s.packages) + " " + l("count.machines", s.machines))
        }
        if s.notVerifiable > 0 { parts.append(l("count.not_verifiable", s.notVerifiable)) }
        if s.muted > 0 { parts.append(l("count.muted", s.muted)) }
        if s.accepted > 0 { parts.append(l("count.accepted", s.accepted)) }
        return parts.joined(separator: " · ")
    }

    /// The row of a newer HeedGuard, and why it has no command.
    public func newRelease(_ r: NewRelease) -> (title: String, detail: String?) {
        let why = r.command == nil ? sentence(r.unavailableReasons, or: r.commandUnavailable) : ""
        return (l("release.available", r.version), why.isEmpty ? nil : l("detail.no_command", why))
    }

    public func machineName(_ g: MachineGroup) -> String {
        g.isLocal ? l("machine.this_mac") : g.name
    }

    /// The line under a server's name: its distribution and whether
    /// the last scan read it. One it could not read says why and that its
    /// findings are those of the previous read. Nil for this Mac.
    public func machineStatus(_ g: MachineGroup, now: Date) -> String? {
        guard !g.isLocal else { return nil }
        var parts: [String] = []
        if let d = g.distro, !d.isEmpty { parts.append(d) }
        let why = serverError(g)
        switch g.status {
        case "ok":
            if let t = g.scannedAt { parts.append(l("server.read", relative(t, now: now))) }
        case "partial":
            parts.append(l("server.partial", why))
        case "skipped":
            parts.append(l("server.skipped", why))
        default:
            parts.append(l("server.unreachable", why))
        }
        // scanned_at is its last full read or its first failed one, so
        // the time is not said here: a stale machine shows as such.
        if g.readFailed {
            parts.append(g.scannedAt == nil ? l("server.never_read") : l("server.kept"))
        }
        return parts.joined(separator: " · ")
    }

    /// The label over a fix command: a server's runs inside
    /// it, never on this Mac. Nil for this Mac's, which need none.
    public func commandLabel(machine: String) -> String? {
        machine == "local" ? nil : l("command.run_on", machine)
    }

    public func commandLabel(_ r: Row) -> String? { commandLabel(machine: r.machine) }
    public func commandLabel(_ g: MachineGroup) -> String? { g.isLocal ? nil : commandLabel(machine: g.id) }

    /// What a server's command does, said before it: "Updates
    /// libssl3 3.0.1 → 3.0.2 and fixes CVE-2024-1", or "Updates 3 packages
    /// (libssl3, openssl and curl) and fixes 5 vulnerabilities". nil
    /// without a command or a row it fixes.
    public func commandSummary(_ g: MachineGroup) -> String? {
        guard let c = g.command else { return nil }
        let rows = (g.urgent + g.warning + g.info).filter { $0.commands.contains(c.text) }
        guard !rows.isEmpty else { return nil }
        var names: [String] = []
        for f in rows.flatMap(\.findings) { if let p = f.package, !names.contains(p) { names.append(p) } }
        names.sort()
        let what: String
        if names.count == 1 {
            let versions = Set(rows.flatMap(\.versions))
            if versions.count == 1, case .one(let to) = rows[0].fixed, rows.allSatisfy({ $0.fixed == rows[0].fixed }), let from = versions.first {
                what = "\(names[0]) \(from) → \(to)"
            } else {
                what = names[0]
            }
        } else if names.isEmpty {
            return nil
        } else {
            let shown = names.count > 3 ? Array(names.prefix(2)) + [l("command.more", names.count - 2)] : names
            what = l("command.packages", names.count, list(shown))
        }
        let fixes = rows.count == 1 ? (rows[0].advisoryID ?? l("group.advisories", 1)) : l("group.advisories", rows.count)
        return l("command.summary", what, fixes)
    }

    public func level(_ level: FindingsDocument.Level) -> String {
        l("level.\(level.rawValue)")
    }

    /// Labels of the folded rows: warnings under urgents, informational,
    /// not verifiable and background findings.
    public func foldedWarnings(_ n: Int) -> String { l("count.warning", n) }
    public func foldedInfo(_ n: Int) -> String { l("count.info", n) }
    public func foldedNotVerifiable(_ n: Int) -> String { l("count.not_verifiable", n) }
    public func foldedBackground(_ n: Int) -> String { l("count.background", n) }
    public func foldedTestData(_ n: Int) -> String { l("count.test_data", n) }

    /// Those it names, worst first.
    static let severities = ["CRITICAL", "HIGH", "MODERATE", "LOW"]

    /// "git and 1 more 1:2.43.0": one row for the packages of an advisory.
    func name(_ r: Row) -> String {
        let package = r.also.isEmpty ? r.finding.package : r.finding.package.map { l("row.and_more", $0, r.also.count) }
        return [package, r.version].compactMap { $0 }.joined(separator: " ")
    }

    /// First line of a row: what it is.
    public func title(_ r: Row) -> String {
        let f = r.finding
        let name = name(r)
        switch f.kind {
        case "malicious":
            return name + " · " + (f.past ? l("title.malicious_past") : l("title.malicious"))
        case "posture":
            // A short title per rule of internal/agents, its ID after it; a rule
            // newer than the app keeps the plain text.
            let check = f.check ?? ""
            let key = "posture.\(check)"
            let t = l(key)
            return t == key ? l("title.posture", check) : "\(t) (\(check))"
        case "eol":
            return runtime(f.package) + " " + (f.support?.line ?? "") + " · " + l("title.eol")
        case "recent":
            return name + " · " + l("title.recent")
        case "outdated":
            // One finding lists every outdated cask, or every app.
            let n = f.locations.filter { $0.machine == r.machine }.count
            switch f.check {
            case "outdated:cask": return l("title.outdated_casks", n)
            case "outdated:app": return l("title.outdated_apps", n)
            case "outdated:heedguard" where f.levelReasons.contains("withdrawn_release"): return name + " · " + l("title.withdrawn_release")
            case "outdated:heedguard": return name + " · " + l("title.new_release")
            default: return name + " · " + l("title.outdated")
            }
        default:
            var t = name
            if let id = r.advisoryID { t += " · " + id }
            if let sev = f.severity?.text, Self.severities.contains(sev) {
                t += " (" + l("severity.\(sev)") + ")"
            }
            return t
        }
    }

    /// A runtime's name as its project writes it.
    func runtime(_ name: String?) -> String {
        ["node": "Node.js", "python": "Python", "go": "Go"][name ?? ""] ?? (name ?? "")
    }

    /// Second line of a row: where, when it is not this Mac, and what to do.
    public func detail(_ r: Row) -> String {
        ([place(r)].compactMap { $0 } + todo(r)).joined(separator: " · ")
    }

    /// Where a row is, when it is not this Mac.
    func place(_ r: Row) -> String? {
        r.machine == "local" ? nil : l("machine.on", r.machine)
    }

    /// What a row says to do, in parts; `reason`, why it has no command,
    /// which is that of its first place.
    func todo(_ r: Row, reason: Bool = true) -> [String] {
        let f = r.finding
        var parts: [String] = []
        let saysReason = reason && saysReason(r)
        let instruction = saysReason ? instruction(r.unavailableReasons) : nil
        if f.kind == "malicious" {
            // A hijacked release with a clean one above it is updated.
            let update: String? = switch r.fixed {
            case .one(let v): l("detail.update_to", v)
            case .varies: l("detail.update_varies")
            case .none: nil
            }
            if f.past {
                parts.append(l("detail.past"))
            } else if let update {
                if f.onlyInLockfiles { parts.append(l("detail.only_lockfile")) }
                if f.fix?.blocked == true { parts.append(l("detail.depends_on", f.fix?.dependsOn ?? "")) } else { parts.append(update) }
                if !f.onlyInLockfiles { parts.append(l("detail.rotate")) }
            } else if f.mayHaveRunOnInstall {
                parts.append(l("detail.install_script"))
            } else if f.onlyInLockfiles {
                parts += [l("detail.only_lockfile"), l("detail.remove_from_project")]
            } else {
                parts.append(l("detail.uninstall"))
            }
        } else if f.kind == "eol", let s = f.support {
            if let since = s.since { parts.append(l("detail.eol_since", since)) }
            if let to = s.moveTo { parts.append(l("detail.eol_move_to", runtime(f.package) + " " + to)) }
        } else if f.kind == "recent" {
            if let day = f.published?.formatted(.iso8601.year().month().day()) {
                parts.append(f.levelReasons.contains("install_script") ? l("detail.recent_script", day) : l("detail.recent", day))
            }
        } else if f.kind == "outdated" {
            let items = f.locations.filter { $0.machine == r.machine }.compactMap { loc -> String? in
                guard let name = loc.package else { return nil }
                guard let v = loc.version, let latest = loc.latest else { return name }
                return "\(name) \(v) → \(latest)"
            }
            if !items.isEmpty { parts.append(items.joined(separator: ", ")) }
        } else if let fix = f.fix {
            switch fix.blocked ? "depends_on" : fix.status == "depends_on" ? "available" : fix.status {
            case "available":
                switch r.fixed {
                case .one(let v):
                    // "Update macOS to 27.3 in System Settings" says it.
                    if instruction?.saysVersion != true { parts.append(l("detail.update_to", v)) }
                case .varies: parts.append(l("detail.update_varies"))
                case .none: break
                }
            case "none_published":
                parts.append(l("detail.no_fix"))
            case "depends_on":
                parts.append(l("detail.depends_on", fix.dependsOn ?? ""))
            default:
                break
            }
        }
        if saysReason {
            parts.append(instruction?.text ?? l("detail.no_command", sentence(r.unavailableReasons, or: r.commandUnavailable)))
        }
        return parts
    }

    /// Whether a row says why it has no command: it has a fix to apply.
    func saysReason(_ r: Row) -> Bool {
        guard r.commands.isEmpty, r.commandUnavailable != nil, let fix = r.finding.fix else { return false }
        return fix.status == "available" || (fix.status == "depends_on" && !fix.blocked)
    }

    /// A not verifiable check, in its machine.
    public func notVerifiable(_ nv: FindingsDocument.NotVerifiable) -> (title: String, detail: String) {
        var reason = l("nv.\(nv.reason)")
        if reason == "nv.\(nv.reason)" { reason = nv.reason }
        var detail = [reason, l("nv.not_counted")]
        if nv.machine != "local" { detail.insert(l("machine.on", nv.machine), at: 0) }
        // A watched folder macOS would not let the engine read.
        if nv.check == "folder", let path = nv.detail {
            return (l("nv.folder", tildePath(path)), detail.joined(separator: " · "))
        }
        // A lockfile only in iCloud.
        if nv.check == "lockfile", let path = nv.detail {
            return (l("nv.lockfile", tildePath(path)), detail.joined(separator: " · "))
        }
        // Looking for what changed between scans; the scan goes on.
        if nv.check == "changes" { return (l("nv.changes"), l("nv.failed")) }
        let said = sentence(nv.detailReasons, or: nv.detail)
        let title = said.isEmpty ? nv.check : "\(nv.check) · \(said)"
        return (title, detail.joined(separator: " · "))
    }

    /// What a resolved row says changed.
    public func resolution(_ r: ResolvedRow) -> String {
        guard let res = r.finding.resolution else { return "" }
        var kind = l("resolved.\(res.kind)")
        if kind == "resolved.\(res.kind)" { kind = res.kind }
        let said = sentence(res.detailReasons, or: res.detail)
        return said.isEmpty ? kind : "\(kind): \(said)"
    }

    public func resolvedSection(_ n: Int) -> String { l("section.resolved", n) }
    public func mutedSection(_ n: Int) -> String { l("section.muted", n) }

    /// "2 days ago", "hace 2 días".
    func relative(_ t: Date, now: Date) -> String {
        let f = RelativeDateTimeFormatter()
        f.locale = l.locale
        f.unitsStyle = .full
        return f.localizedString(for: t, relativeTo: now)
    }
}
