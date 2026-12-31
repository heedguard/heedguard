import Foundation

/// Findings shown as one row, because they are one thing to do: those of a
/// site its command fixes together (python 3.12.11 with 45 advisories is one
/// install and one command, not 45 rows), or, without such a command, the
/// advisories of one package that share places.
public struct FindingGroup: Sendable, Identifiable, Equatable {
    /// What it gathers, the machine and the list it is in: a site or a
    /// package can have rows in more than one fold.
    public let id: String
    /// The site whose command fixes them; nil for a package's advisories.
    public let site: FindingsDocument.Site?
    /// Its rows, worst first; never empty.
    public let rows: [Row]

    /// The rows its command fixes, and those it leaves: with no fix, with
    /// one that depends on others, or with a text to paste. Without a
    /// command, it leaves them all.
    public var fixed: [Row] { site == nil ? [] : rows.filter(Self.covered) }
    public var left: [Row] { site == nil ? rows : rows.filter { !Self.covered($0) } }
    /// Findings of the site the command also fixes, not in this group: of
    /// another level, or muted.
    public var more: Int {
        guard let site else { return 0 }
        // The engine counts a finding when it fixes one of its places.
        let counted = rows.flatMap(\.findings).filter { $0.locations.contains { $0.site == site.id && Self.hasShell($0) } }
        return max(0, (site.command?.fixes ?? 0) - counted.count)
    }

    static func covered(_ r: Row) -> Bool { r.findings.flatMap { $0.places(on: r.machine) }.allSatisfy(hasShell) }

    /// The engine leaves test data out of a site's command.
    private static func hasShell(_ l: FindingsDocument.Location) -> Bool {
        l.command != nil && l.command?.paste != true && l.testData != true
    }

    public var machine: String { site?.machine ?? rows.first?.machine ?? "local" }
    public var level: FindingsDocument.Level { rows.map(\.level).min() ?? .info }
    public var command: String? { site?.command?.text }
    /// Where it is: its site, or each place of the package.
    public var paths: [String] {
        if let site { return [site.path] }
        var seen = Set<String>()
        return rows.flatMap { r in r.findings.flatMap { $0.places(on: r.machine) } }.compactMap(\.path).filter { seen.insert($0).inserted }
    }
    /// What says that all of it could go instead of being updated: only when
    /// every place says the same. A package can be in several, and the
    /// command of one would pass for all.
    public var removal: FindingDetail.Removal? {
        let places = rows.flatMap { r in r.findings.flatMap { $0.places(on: r.machine) } }
        guard let first = places.first?.unneeded, places.allSatisfy({ $0.unneeded == first }) else { return nil }
        return FindingDetail.Removal(unneeded: first, paths: [])
    }
    /// Every package and version in it, each once.
    var packages: [String] {
        var seen = Set<String>()
        return rows.flatMap(\.findings).compactMap(\.package).filter { seen.insert($0).inserted }
    }
    var versions: [String] {
        Set(rows.flatMap(\.versions)).sorted { $0.compare($1, options: .numeric) == .orderedAscending }
    }
    /// The severity of its worst advisory, when one has it.
    var severity: String? {
        rows.flatMap(\.findings).compactMap { f in PanelText.severities.firstIndex(of: f.severity?.shown ?? "") }.min().map { PanelText.severities[$0] }
    }
    /// Whether it goes by its package: always without a site, and with one
    /// when every row is of the same package and version (a runtime, a
    /// formula).
    var byPackage: Bool {
        guard site != nil, let f = rows.first else { return true }
        return f.finding.package != nil && f.also.isEmpty
            && rows.allSatisfy { $0.finding.package == f.finding.package && $0.also.isEmpty && $0.versions == f.versions }
    }

    public static func == (a: FindingGroup, b: FindingGroup) -> Bool { a.id == b.id && a.rows == b.rows }

    /// Whether this is `old` in a newer read. A package's group is named
    /// after its first row, which may be the one that was fixed.
    public func continues(_ old: FindingGroup) -> Bool {
        if id == old.id { return true }
        guard site == nil, old.site == nil else { return false }
        return !Set(rows.map(\.id)).isDisjoint(with: old.rows.map(\.id))
    }
}

/// A line of a list: one finding, or a group.
public enum ListItem: Sendable, Identifiable, Equatable {
    case row(Row)
    case group(FindingGroup)

    public var id: String {
        switch self {
        case .row(let r): r.id
        case .group(let g): g.id
        }
    }
}

extension FindingGroup {
    /// The rows of one list, gathered. First, those whose every location on
    /// their machine is in one site with a command, when that site has two or
    /// more and its command fixes some. Then, of the rest, the advisories of
    /// one package that share a place, directly or through others, with a
    /// command or not: updating it there is one task.
    ///
    /// They go by level and, except the urgent ones, by name, to find one in
    /// a long list. Urgent ones keep the order they come in, worst first, and
    /// so do those of the same name.
    public static func items(_ rows: [Row], sites: [FindingsDocument.Site], list: String, text: PanelText) -> [ListItem] {
        byName(gathered(byName(rows) { ($0.level, text.sortName($0)) }, sites: sites, list: list)) {
            switch $0 {
            case .row(let r): (r.level, text.sortName(r))
            case .group(let g): (g.level, text.sortName(g))
            }
        }
    }

    private static func byName<T>(_ all: [T], _ key: (T) -> (level: FindingsDocument.Level, name: String)) -> [T] {
        all.enumerated().map { (i: $0.offset, key: key($0.element), item: $0.element) }.sorted { a, b in
            if a.key.level != b.key.level { return a.key.level < b.key.level }
            if a.key.level != .urgent {
                let o = a.key.name.compare(b.key.name, options: [.caseInsensitive, .diacriticInsensitive, .numeric])
                if o != .orderedSame { return o == .orderedAscending }
            }
            return a.i < b.i
        }.map(\.item)
    }

    private static func gathered(_ rows: [Row], sites: [FindingsDocument.Site], list: String) -> [ListItem] {
        var byID: [String: FindingsDocument.Site] = [:]
        for s in sites where s.command != nil { byID[s.id] = s }
        var keys: [Key?] = rows.map { siteOf($0, in: byID).map(Key.site) }
        var members = gather(rows, keys)
        let rest = rows.indices.filter { i in
            guard let k = keys[i], let ms = members[k] else { return true }
            return ms.count < 2 || !ms.contains(where: covered)
        }
        for (i, first) in linked(rest, by: { places(rows[$0]) }) { keys[i] = .package(first) }
        for i in rest where places(rows[i]).isEmpty { keys[i] = nil }
        members = gather(rows, keys)
        var items: [ListItem] = []
        var placed = Set<Key>()
        for (r, k) in zip(rows, keys) {
            guard let k, let ms = members[k], ms.count > 1 else {
                items.append(.row(r))
                continue
            }
            guard placed.insert(k).inserted else { continue }
            switch k {
            case .site(let s):
                items.append(.group(FindingGroup(id: "\(s)@\(r.machine)#\(list)", site: byID[s], rows: ms)))
            case .package:
                // Its first row: no other group has it.
                items.append(.group(FindingGroup(id: "package:\(r.id)#\(list)", site: nil, rows: ms)))
            }
        }
        return items
    }

    private enum Key: Hashable {
        case site(String)
        /// The index of its first row.
        case package(Int)
    }

    /// A package where it is installed.
    private struct Place: Hashable {
        let machine: String, ecosystem: String?, package: String?
        let site: String?, path: String?, version: String?
    }

    private static func gather(_ rows: [Row], _ keys: [Key?]) -> [Key: [Row]] {
        var out: [Key: [Row]] = [:]
        for (r, k) in zip(rows, keys) { if let k { out[k, default: []].append(r) } }
        return out
    }

    /// The one site with a command that has every place of a row.
    private static func siteOf(_ r: Row, in sites: [String: FindingsDocument.Site]) -> String? {
        let ids = Set(r.findings.flatMap { $0.places(on: r.machine) }.map { $0.site ?? "" })
        guard ids.count == 1, let id = ids.first, sites[id] != nil else { return nil }
        return id
    }

    /// Where a row's package is. Only of advisories: a malicious package, an
    /// end of life or a setting is a thing of its own.
    private static func places(_ r: Row) -> Set<Place> {
        guard r.finding.kind == "advisory", r.finding.package != nil else { return [] }
        return Set(r.findings.flatMap { f in
            f.places(on: r.machine).map {
                Place(machine: r.machine, ecosystem: f.ecosystem, package: f.package, site: $0.site, path: $0.path, version: $0.version)
            }
        })
    }

    /// Each index with the first of those it is linked to by a common place.
    private static func linked(_ indices: [Int], by places: (Int) -> Set<Place>) -> [Int: Int] {
        var parent: [Int: Int] = [:]
        func root(_ i: Int) -> Int {
            var i = i
            while let p = parent[i], p != i { i = p }
            return i
        }
        var owner: [Place: Int] = [:]
        for i in indices {
            parent[i] = i
            for p in places(i) {
                guard let o = owner[p] else { owner[p] = i; continue }
                let (a, b) = (root(o), root(i))
                parent[max(a, b)] = min(a, b)
            }
        }
        return Dictionary(uniqueKeysWithValues: indices.map { ($0, root($0)) })
    }
}

extension PanelText {
    /// What a row is found by in a list by name: its package, or its title
    /// when that starts with another thing.
    func sortName(_ r: Row) -> String {
        ["posture", "eol", "outdated"].contains(r.finding.kind) ? title(r) : r.finding.package ?? title(r)
    }

    func sortName(_ g: FindingGroup) -> String { g.byPackage ? g.packages.first ?? "" : g.site?.name ?? "" }

    /// "python 3.12.11 · 45 vulnerabilities (high)", or the site's name when
    /// its rows are of different packages. The severity is the worst one.
    public func title(_ g: FindingGroup) -> String {
        what(g) + (g.severity.map { " (" + l("severity.\($0)") + ")" } ?? "")
    }

    private func what(_ g: FindingGroup) -> String {
        if g.byPackage {
            let all = g.packages
            let name = all.count > 1 ? l("row.and_more", all[0], all.count - 1) : all.first
            let version = g.versions.count == 1 ? g.versions[0] : nil
            return [name, version].compactMap { $0 }.joined(separator: " ") + " · " + l("group.advisories", g.rows.count)
        }
        return (g.site?.name ?? "") + " · " + l("group.findings", g.rows.count)
    }

    /// "One command fixes them all", or what they have in common to do, on
    /// its machine when it is a server.
    public func detail(_ g: FindingGroup) -> String {
        var parts: [String] = []
        if g.machine != "local" { parts.append(l("machine.on", g.machine)) }
        parts.append(does(g))
        return parts.joined(separator: " · ")
    }

    /// "One command fixes them all", or how many of them. Without a command,
    /// what every row says.
    func does(_ g: FindingGroup) -> String {
        if g.site == nil {
            let says = shared(g)
            return says.isEmpty ? l("group.varies") : says.joined(separator: " · ")
        }
        return g.left.isEmpty ? l("group.one_command") : l("group.one_command_some", g.fixed.count, g.rows.count)
    }

    /// What every row of a package's group says to do, said once.
    func common(_ g: FindingGroup) -> [String] {
        guard g.site == nil, let first = g.rows.first else { return [] }
        let others = g.rows.dropFirst().map { Set(own($0)) }
        return own(first).filter { part in others.allSatisfy { $0.contains(part) } }
    }

    /// What a row says to do, with why it has no command only when that is
    /// so in all its places: the first one's would pass for the others'.
    private func own(_ r: Row) -> [String] {
        let places = r.findings.flatMap { $0.places(on: r.machine) }
        return todo(r, reason: places.allSatisfy { $0.unavailableReasons == places[0].unavailableReasons })
    }

    /// "3 versions: 22.23.4, 22.23.5 and 24.22.1".
    private func versions(_ all: [String]) -> String {
        l("group.versions", all.count, list(all.count > 5 ? Array(all.prefix(4)) + [l("command.more", all.count - 4)] : all))
    }

    /// What is true of a whole package's group: its versions, when there are
    /// several, and what its rows have in common to do.
    private func shared(_ g: FindingGroup) -> [String] {
        g.site == nil ? (g.versions.count > 1 ? [versions(g.versions)] : []) + common(g) : []
    }

    /// The same over the rows of the opened group; nil when there is nothing
    /// to say, or a command is there in its place.
    public func summary(_ g: FindingGroup) -> String? {
        let says = shared(g)
        return says.isEmpty ? nil : says.map(Self.capitalized).joined(separator: ". ")
    }

    /// Second line of a row inside its group: only what the group does not
    /// say over it.
    public func detail(_ r: Row, in g: FindingGroup) -> String {
        guard g.site == nil else { return detail(r) }
        let same = Set(common(g))
        // The title has the version when it is only one.
        let some = r.versions.count > 1 && r.versions.count < g.versions.count
        return ((some ? [list(r.versions.sorted { $0.compare($1, options: .numeric) == .orderedAscending })] : [])
            + own(r).filter { !same.contains($0) }).joined(separator: " · ")
    }

    /// Where the group is: its first places, and how many more.
    public func paths(_ g: FindingGroup) -> String {
        let all = g.paths.map { g.machine == "local" ? tildePath($0) : $0 }
        // One over the limit takes the room of "1 more".
        guard all.count > 6 else { return all.joined(separator: "\n") }
        return (all.prefix(5) + [l("command.more", all.count - 5)]).joined(separator: "\n")
    }

    /// Over the command: what it fixes of the group, and that it also
    /// changes other dependencies of the site.
    public func fixes(_ g: FindingGroup) -> String {
        switch (g.left.isEmpty, g.more) {
        case (true, 0): l("group.fixes")
        case (true, _): l("group.fixes_more", g.fixed.count, g.more, g.site?.name ?? "")
        case (false, 0): l("group.fixes_some", g.fixed.count, g.rows.count)
        case (false, _): l("group.fixes_some_more", g.fixed.count, g.rows.count, g.more, g.site?.name ?? "")
        }
    }
}
