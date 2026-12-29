import Foundation

/// The window "Activity" in words: one line
/// per run that reads without opening it, and its sections in a fixed order.
/// Empty sections that always count (resolutions, errors) say "None", so it
/// shows they were looked at.
extension PanelText {
    /// "312 new advisories · 309 not installed · 3 versions not affected · 0
    /// affect you", "2,437 packages on 3 machines · 2 installed, 5 updated,
    /// 0 removed · 1 resolved".
    public func summary(_ r: ActivityRun) -> String {
        var parts: [String] = []
        if let s = r.scan {
            let packages = (s.machines ?? []).reduce(0) { $0 + $1.packages }
            parts.append(l("count.packages", packages) + " " + l("count.machines", (s.machines ?? []).count))
        }
        if let c = r.changes, c.installed.count + c.updated.count + c.removed.count > 0 {
            parts.append([l("activity.installed", c.installed.count), l("activity.updated_packages", c.updated.count),
                          l("activity.removed", c.removed.count)].joined(separator: ", "))
        }
        if let m = r.match {
            parts.append(l("count.new_advisories", m.newAdvisories ?? 0))
            parts.append(l("count.not_installed", (m.notInstalled ?? [:]).values.reduce(0, +)))
            parts.append(l("count.version_not_affected", (m.versionNotAffected ?? []).count))
            parts.append(l("count.affect_you", r.affecting))
        } else if r.scan == nil, !r.all("update").isEmpty {
            let n = r.all("update").flatMap { $0.sources ?? [] }.reduce(0) { $0 + ($1.recordsChanged ?? 0) }
            parts.append(l("activity.updated", l("count.records_changed", n)))
        }
        let decisions = r.all("decision").count
        if decisions > 0 { parts.append(l("count.decisions", decisions)) }
        let settings = r.all("config").count
        if settings > 0 { parts.append(l("count.settings_changed", settings)) }
        let resolved = r.all("resolution").count
        if resolved > 0 { parts.append(l("count.resolved", resolved)) }
        let errors = r.errors.count
        if errors > 0 { parts.append(l("count.errors", errors)) }
        return parts.isEmpty ? l("activity.nothing") : parts.joined(separator: " · ")
    }

    /// What ran and how long it took, on the right of the row.
    public func kind(_ r: ActivityRun) -> String {
        let k: String
        switch r.kind {
        case .scan: k = l("activity.kind.scan")
        case .changes: k = l("activity.kind.changes")
        case .advisories: k = l("activity.kind.advisories")
        case .decision: k = l("activity.kind.decision")
        case .settings: k = l("activity.kind.settings")
        case .other: k = l("activity.kind.other")
        }
        guard let ms = r.scan?.durationMS, ms > 0 else { return k }
        return k + " · " + duration(ms)
    }

    /// "3 min 12 s", "41 s".
    func duration(_ ms: Int) -> String {
        let f = DateComponentsFormatter()
        var cal = Calendar(identifier: .gregorian)
        cal.locale = l.locale
        f.calendar = cal
        f.unitsStyle = .abbreviated
        f.allowedUnits = ms >= 3_600_000 ? [.hour, .minute] : ms >= 60_000 ? [.minute, .second] : [.second]
        return f.string(from: max(1, Double(ms) / 1000)) ?? ""
    }

    /// "Today, 10:31", "hoy, 10:31", then the date.
    public func when(_ r: ActivityRun) -> String {
        let f = DateFormatter()
        f.locale = l.locale
        f.dateStyle = .short
        f.timeStyle = .short
        f.doesRelativeDateFormatting = true
        return f.string(from: r.at)
    }

    public struct Section: Equatable, Sendable {
        public let title: String
        public let lines: [String]
    }

    /// The detail of a run, in this order: inventory, new
    /// advisories, discards, affecting you, decisions, settings,
    /// resolutions and errors.
    public func sections(_ r: ActivityRun) -> [Section] {
        var out: [Section] = []
        if r.scan != nil || r.changes != nil {
            var lines = (r.scan?.machines ?? []).map { m in
                let name = m.id == "local" ? l("machine.this_mac") : m.id
                return m.status == "ok" ? "\(name) · " + l("count.packages", m.packages)
                    : "\(name) · " + l("activity.machine_not_read", word("activity.status", m.status))
            }
            if r.kind == .changes { lines.append(l("activity.only_changes")) }
            if let c = r.changes {
                for (key, ch) in [("activity.installed", c.installed), ("activity.updated_packages", c.updated),
                                  ("activity.removed", c.removed)] where ch.count > 0 {
                    var line = l(key, ch.count)
                    if let first = ch.first, !first.isEmpty {
                        line += ": " + first.prefix(5).joined(separator: ", ")
                        if ch.count > 5 { line += " " + l("activity.and_more", ch.count - 5) }
                    }
                    lines.append(line)
                }
            }
            out.append(Section(title: l("activity.section.inventory"), lines: lines))
        }
        if let m = r.match {
            out.append(Section(title: l("activity.section.new"), lines: [l("count.new_advisories", m.newAdvisories ?? 0)]))
            let ni = m.notInstalled ?? [:]
            var lines = [l("count.not_installed", ni.values.reduce(0, +))]
            let eco = ni.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }
            if !eco.isEmpty { lines.append(eco.map { "\($0.key) \($0.value)" }.joined(separator: " · ")) }
            let vna = m.versionNotAffected ?? []
            lines.append(l("count.version_not_affected", vna.count))
            lines += vna.map { l("activity.not_affected", $0.advisory, $0.package, $0.affected, $0.version) }
            lines.append(l("count.muted", m.muted ?? 0))
            out.append(Section(title: l("activity.section.discards"), lines: lines))
            out.append(Section(title: l("activity.section.affecting"), lines: [l("count.affect_you", r.affecting)]))
        }
        let decisions = r.all("decision").compactMap { d -> String? in
            guard let dec = d.decision else { return nil }
            let target = dec.target?.finding ?? dec.target?.repo.map { tildePath($0) } ?? ""
            return [dec.id, word("activity.action", dec.action), word("activity.change", d.change ?? ""), target,
                    d.origin?.via == "app" ? l("activity.from_app") : ""]
                .filter { !$0.isEmpty }.joined(separator: " · ")
        }
        if !decisions.isEmpty { out.append(Section(title: l("activity.section.decisions"), lines: decisions)) }
        let keys = r.all("config").compactMap(\.key)
        if !keys.isEmpty { out.append(Section(title: l("activity.section.settings"), lines: keys.map { word("setting", $0) })) }
        let resolutions = r.all("resolution").map { x in
            [x.finding ?? "", word("resolved", x.resolution ?? ""), sentence(x.detailReasons, or: x.detail)].filter { !$0.isEmpty }.joined(separator: " · ")
        }
        out.append(Section(title: l("activity.section.resolutions"), lines: resolutions.isEmpty ? [l("activity.no_resolutions")] : resolutions))
        let errors = r.errors
        out.append(Section(title: l("activity.section.errors"), lines: errors.isEmpty ? [l("activity.no_errors")] : errors))
        return out
    }

    /// "Copy entry": the row and its sections as plain text.
    public func plainText(_ r: ActivityRun) -> String {
        var s = when(r) + "  " + summary(r) + "  (" + kind(r) + ")\n"
        for sec in sections(r) {
            s += "\n" + sec.title + "\n" + sec.lines.map { "  " + $0 }.joined(separator: "\n") + "\n"
        }
        return s
    }

    public func filter(_ f: ActivityFilter) -> String { l("activity.filter.\(f.rawValue)") }

    /// A value the engine names, in words when the catalog has it, else as
    /// the engine wrote it.
    func word(_ prefix: String, _ value: String) -> String {
        guard !value.isEmpty else { return "" }
        let key = "\(prefix).\(value)"
        let w = l(key)
        return w == key ? value : w
    }
}
