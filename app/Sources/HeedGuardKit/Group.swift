import Foundation

/// Findings one site's command fixes together, shown as one row
/// («Presentación por sitio»): python 3.12.11 with 45 advisories is
/// one install and one command, not 45 rows.
public struct SiteGroup: Sendable, Identifiable, Equatable {
    /// The site's ID, the machine and the list it is in: a site can have
    /// rows in more than one fold.
    public let id: String
    public let site: FindingsDocument.Site
    /// Its rows, worst first.
    public let rows: [Row]

    /// The rows its command fixes, and those it leaves: with no fix, with
    /// one that depends on others, or with a text to paste.
    public var fixed: [Row] { rows.filter(Self.covered) }
    public var left: [Row] { rows.filter { !Self.covered($0) } }
    /// Findings of the site the command also fixes, not in this group: of
    /// another level, or muted.
    public var more: Int {
        // The engine counts a finding when it fixes one of its places.
        let counted = rows.flatMap(\.findings).filter { $0.locations.contains { $0.site == site.id && Self.hasShell($0) } }
        return max(0, (site.command?.fixes ?? 0) - counted.count)
    }

    static func covered(_ r: Row) -> Bool { r.findings.flatMap { $0.places(on: r.machine) }.allSatisfy(hasShell) }

    /// The engine leaves test data out of a site's command.
    private static func hasShell(_ l: FindingsDocument.Location) -> Bool {
        l.command != nil && l.command?.paste != true && l.testData != true
    }

    public var machine: String { site.machine }
    public var level: FindingsDocument.Level { rows.map(\.level).min() ?? .info }
    public var command: String? { site.command?.text }
    /// One package and version for every row (a runtime, a formula), so the
    /// title can name it; otherwise the site's name.
    public var package: (name: String, version: String?)? {
        guard let f = rows.first, let name = f.finding.package else { return nil }
        return rows.allSatisfy({ $0.finding.package == name && $0.also.isEmpty && $0.version == f.version }) ? (name, f.version) : nil
    }

    public static func == (a: SiteGroup, b: SiteGroup) -> Bool { a.id == b.id && a.rows == b.rows }
}

/// A line of a list: one finding, or a site's group.
public enum ListItem: Sendable, Identifiable, Equatable {
    case row(Row)
    case group(SiteGroup)

    public var id: String {
        switch self {
        case .row(let r): r.id
        case .group(let g): g.id
        }
    }
}

extension SiteGroup {
    /// The rows of one list, with those whose every location on their
    /// machine is in one site with a command gathered under it, when that
    /// site has two or more and its command fixes some. A group takes the
    /// place of its first row.
    public static func items(_ rows: [Row], sites: [FindingsDocument.Site], list: String) -> [ListItem] {
        var byID: [String: FindingsDocument.Site] = [:]
        for s in sites where s.command != nil { byID[s.id] = s }
        func siteOf(_ r: Row) -> String? {
            let ids = Set(r.findings.flatMap { $0.places(on: r.machine) }.map { $0.site ?? "" })
            guard ids.count == 1, let id = ids.first, byID[id] != nil else { return nil }
            return id
        }
        var members: [String: [Row]] = [:]
        for r in rows {
            if let s = siteOf(r) { members[s, default: []].append(r) }
        }
        var items: [ListItem] = []
        var placed = Set<String>()
        for r in rows {
            guard let s = siteOf(r), let ms = members[s], ms.count > 1, ms.contains(where: covered), let site = byID[s] else {
                items.append(.row(r))
                continue
            }
            if placed.insert(s).inserted {
                items.append(.group(SiteGroup(id: "\(s)@\(r.machine)#\(list)", site: site, rows: ms)))
            }
        }
        return items
    }
}

extension PanelText {
    /// "python 3.12.11 · 45 vulnerabilities", or the site's name when its
    /// rows are of different packages.
    public func title(_ g: SiteGroup) -> String {
        if let p = g.package {
            return ([p.name, p.version].compactMap { $0 }.joined(separator: " ")) + " · " + l("group.advisories", g.rows.count)
        }
        return g.site.name + " · " + l("group.findings", g.rows.count)
    }

    /// "One command fixes them all", on its machine when it is a server: a
    /// group only forms around a site with a command.
    public func detail(_ g: SiteGroup) -> String {
        var parts: [String] = []
        if g.machine != "local" { parts.append(l("machine.on", g.machine)) }
        parts.append(does(g))
        return parts.joined(separator: " · ")
    }

    /// "One command fixes them all", or how many of them.
    func does(_ g: SiteGroup) -> String {
        g.left.isEmpty ? l("group.one_command") : l("group.one_command_some", g.fixed.count, g.rows.count)
    }

    /// Over the command: what it fixes of the group, and that it also
    /// changes other dependencies of the site.
    public func fixes(_ g: SiteGroup) -> String {
        switch (g.left.isEmpty, g.more) {
        case (true, 0): l("group.fixes")
        case (true, _): l("group.fixes_more", g.fixed.count, g.more, g.site.name)
        case (false, 0): l("group.fixes_some", g.fixed.count, g.rows.count)
        case (false, _): l("group.fixes_some_more", g.fixed.count, g.rows.count, g.more, g.site.name)
        }
    }
}
