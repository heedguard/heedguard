import Foundation

/// What the search of the panel found: open and muted rows, in the
/// panel's order, then the resolved ones.
public struct SearchResult: Sendable, Equatable {
    public var open: [Row] = []
    public var resolved: [ResolvedRow] = []
    public var count: Int { open.count + resolved.count }
    public init(open: [Row] = [], resolved: [ResolvedRow] = []) {
        self.open = open
        self.resolved = resolved
    }

    /// The rest, without the rows already on screen.
    public func without(_ shown: Set<String>) -> SearchResult {
        SearchResult(open: open.filter { !shown.contains($0.id) }, resolved: resolved)
    }
}

/// Every finding of the panel with the text it can be found by: what it
/// is, its IDs, its machine and where it is. Built once per findings.json,
/// so that each key typed only compares.
public struct SearchIndex: Sendable {
    struct Entry: Sendable {
        let text: String
        let ids: Set<String>
    }

    private let open: [(row: Row, entry: Entry)]
    private let resolved: [(row: ResolvedRow, entry: Entry)]

    public init(_ panel: Panel, sites: [FindingsDocument.Site], text t: PanelText) {
        var names: [String: String] = [:]
        for s in sites where names[s.id] == nil { names[s.id] = s.name }
        let machines = Dictionary(panel.machines.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })
        func entry(_ fs: [FindingsDocument.Finding], machine: String, title: String) -> Entry {
            let ids = fs.flatMap { f in [f.id] + f.aliases + f.advisories.map(\.id) }
            var parts = [title, machines[machine] ?? machine] + fs.flatMap { [$0.ecosystem ?? "", $0.package ?? "", $0.check ?? ""] } + ids
            for l in fs.flatMap(\.locations) {
                parts += [l.path ?? "", l.version ?? "", l.package ?? "", l.site.flatMap { names[$0] } ?? ""]
            }
            return Entry(text: SearchIndex.fold(parts.joined(separator: "\n")), ids: Set(ids.map { $0.uppercased() }))
        }
        var seen = Set<String>()
        var open: [(Row, Entry)] = []
        let rows = panel.machines.flatMap { $0.urgent + $0.warning + $0.info + $0.testData } + panel.muted
        for r in rows where seen.insert(r.id).inserted {
            open.append((r, entry(r.findings, machine: r.machine, title: t.title(r))))
        }
        self.open = open
        resolved = panel.resolved.map { ($0, entry([$0.finding], machine: $0.finding.machine ?? "local", title: t.title($0.finding))) }
    }

    /// Every word must be in a finding. A text with advisory IDs, such as
    /// a pasted message, finds those that have any of them instead.
    public func find(_ query: String) -> SearchResult {
        let q = String(query.prefix(2000))
        let ids = Set(AdvisoryCheck.ids(in: q).map { $0.uppercased() })
        let words = SearchIndex.fold(q).split(whereSeparator: \.isWhitespace).prefix(8).map(String.init)
        guard !words.isEmpty else { return SearchResult() }
        func hit(_ e: Entry) -> Bool {
            ids.isEmpty ? words.allSatisfy { e.text.contains($0) } : !e.ids.isDisjoint(with: ids)
        }
        return SearchResult(open: open.filter { hit($0.entry) }.map(\.row),
                            resolved: resolved.filter { hit($0.entry) }.map(\.row))
    }

    static func fold(_ s: String) -> String {
        s.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: nil)
    }
}
