import Foundation

/// What VoiceOver reads and announces (Accessibility). The
/// glyphs are decorative: the level is read as a word, and a row is one
/// element read whole.
extension PanelText {
    /// A row: level, what, where and what to do, in sentences
    /// ("Urgent. colrs-term 2.1.4, malicious package, on this Mac. …").
    public func accessibilityLabel(_ r: Row) -> String {
        sentences(level(r.level), [spoken(title(r)), on(r.machine)], todo(r))
    }

    /// A site's group, the same way.
    public func accessibilityLabel(_ g: SiteGroup) -> String {
        sentences(level(g.level), [spoken(title(g)), on(g.machine)],
                  [does(g)])
    }

    /// A machine's header, read as a heading with its count ("This Mac, 3
    /// urgent and 2 warnings").
    public func heading(_ g: MachineGroup) -> String {
        let n = counts(urgent: g.urgent.count, warning: g.warning.count)
        return n.isEmpty ? machineName(g) : l("access.pair_comma", machineName(g), n)
    }

    /// A folded row with its state ("3 informational, collapsed").
    public func fold(_ label: String, open: Bool) -> String {
        l("access.pair_comma", label, open ? l("panel.expanded") : l("panel.collapsed"))
    }

    /// Said when a scan ends: what is left, or that nothing changed since
    /// the panel before it.
    public func scanFinished(before: Panel?, after: Panel, now: Date) -> String {
        changes(before: before, after: after, now: now).map { l("scan.finished", $0) } ?? l("scan.finished_unchanged")
    }

    /// The same after updating the advisories alone.
    public func updateFinished(before: Panel?, after: Panel, now: Date) -> String {
        changes(before: before, after: after, now: now).map { l("update.finished", $0) } ?? l("update.finished_unchanged")
    }

    /// The counts, or the verdict, after a run; nil when nothing changed.
    private func changes(before: Panel?, after: Panel, now: Date) -> String? {
        if let before, before.verdict != .firstScan, Self.openRows(before) == Self.openRows(after) { return nil }
        let what: String
        if case .attention(let u, let w) = after.verdict {
            what = counts(urgent: u, warning: w)
        } else {
            what = verdict(after, now: now)
            if what.hasSuffix(".") { return String(what.dropLast()) }
        }
        return what
    }

    /// "2 urgent and 3 warnings", "1 warning", or nothing.
    func counts(urgent u: Int, warning w: Int) -> String {
        let parts = [u > 0 ? l("count.urgent", u) : nil, w > 0 ? l("count.warning", w) : nil].compactMap { $0 }
        return parts.count == 2 ? l("access.and", parts[0], parts[1]) : parts.first ?? ""
    }

    /// The rows of a panel and their levels, to tell whether a scan
    /// changed anything.
    static func openRows(_ p: Panel) -> [String: FindingsDocument.Level] {
        var m: [String: FindingsDocument.Level] = [:]
        for g in p.machines { for r in g.urgent + g.warning + g.info + g.testData { m[r.id] = r.level } }
        return m
    }

    /// "on this Mac", "on web-01": mid-sentence.
    func on(_ machine: String) -> String {
        machine == "local" ? l("access.this_mac") : l("access.on", machine)
    }

    /// A title as it is read: the visual separator is a pause.
    func spoken(_ s: String) -> String { s.replacingOccurrences(of: " · ", with: ", ") }

    /// "Level. what, where. what to do."
    func sentences(_ level: String, _ what: [String], _ todo: [String]) -> String {
        var s = level + ". " + what.joined(separator: ", ") + "."
        let t = todo.map(spoken).joined(separator: ", ")
        if let first = t.first {
            s += " " + String(first).uppercased(with: l.locale) + t.dropFirst() + (t.hasSuffix(".") ? "" : ".")
        }
        return s
    }
}
