import Foundation

/// What a run brings up to date: each has its row in the panel's header,
/// with its time and its button.
public enum RunPart: Sendable, Equatable {
    case scan, advisories
}

extension EngineProgress {
    /// The row that shows this run. An update stays in its own while it
    /// matches what it brought; a scheduled run goes from one to the other,
    /// and its match belongs to what it was doing before (`previous`).
    public func part(after previous: RunPart? = nil) -> RunPart {
        switch (command, phase) {
        case ("update", _), ("run", "advisories"): .advisories
        case ("run", "inventory"), ("run", "servers"): .scan
        case ("run", _): previous ?? .advisories
        default: .scan
        }
    }
}

/// A row of the panel's header.
public struct StatusLine: Equatable, Sendable {
    public let text: String
    /// Over 48 h without a scan or 24 h without advisories: it offers its
    /// button with words.
    public let stale: Bool
    /// The exact time, for the tooltip.
    public let exact: String?
}

extension PanelText {
    /// The top of the header: the verdict, and the counts for the line under
    /// it. Not verifiable, muted and accepted are always there
    /// when there is any; the packages go last, as what matters
    /// least.
    public func headline(_ p: Panel) -> (verdict: String, counts: String) {
        var v = verdict(p)
        if v.hasSuffix(".") { v.removeLast() }
        let s = p.summary
        var parts: [String] = []
        if s.notVerifiable > 0 { parts.append(l("count.not_verifiable", s.notVerifiable)) }
        if s.muted > 0 { parts.append(l("count.muted", s.muted)) }
        if s.accepted > 0 { parts.append(l("count.accepted", s.accepted)) }
        if s.lastScan != nil { parts.append(l("count.packages", s.packages)) }
        return (v, parts.joined(separator: " · "))
    }

    /// When the last scan was. After a recent scan that could not read a
    /// machine for over 48 h, it is that machine's time that matters.
    public func scanLine(_ p: Panel, now: Date) -> StatusLine {
        guard let at = p.summary.lastScan else {
            return StatusLine(text: l("summary.never"), stale: false, exact: nil)
        }
        let when = relative(at, now: now), scanned = l("status.scanned", when)
        guard let m = p.staleMachine else { return StatusLine(text: scanned, stale: false, exact: exact(at)) }
        guard let since = m.since, now.timeIntervalSince(at) <= Staleness.inventoryMaxAge else {
            return StatusLine(text: l("status.scan_stale", when), stale: true, exact: exact(at))
        }
        return StatusLine(text: l("status.machine_stale", m.name ?? l("check.this_mac"), relative(since, now: now)),
                          stale: true, exact: "\(exact(since)) · \(scanned)")
    }

    /// When the advisories were last updated. Without a date none is made up.
    public func advisoriesLine(_ p: Panel, now: Date) -> StatusLine {
        guard let at = p.advisoriesAt else {
            return StatusLine(text: l("status.database_never"), stale: p.advisoriesStale, exact: nil)
        }
        let when = relative(at, now: now)
        return StatusLine(text: p.advisoriesStale ? l("status.database_stale", when) : l("status.database", when),
                          stale: p.advisoriesStale, exact: exact(at))
    }

    /// A row's text while its part runs: where it is, once the engine says.
    public func busyLine(_ part: RunPart, _ p: EngineProgress?) -> String {
        p.flatMap { $0.part(after: part) == part ? progress($0) : nil }
            ?? (part == .scan ? l("action.scanning") : l("progress.advisories"))
    }

    private func exact(_ t: Date) -> String {
        let f = DateFormatter()
        f.locale = l.locale
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: t)
    }
}
