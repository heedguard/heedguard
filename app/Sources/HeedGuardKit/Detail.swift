import Foundation

/// A finding's detail, opened from its row: every
/// location on the row's machine with its command, the advisory IDs to
/// copy, and the decisions it allows.
public struct FindingDetail: Sendable, Equatable {
    public let row: Row
    public let locations: [Location]
    /// Its test data, apart, when others are to fix.
    public let testLocations: [Location]
    /// Advisory IDs and aliases, those that matter first, each once.
    /// Copyable text, never links.
    public let identifiers: [String]
    /// How many show before the fold: a macOS update has hundreds.
    static let shownIdentifiers = 6
    public var mainIdentifiers: ArraySlice<String> { identifiers.prefix(Self.shownIdentifiers) }
    public var otherIdentifiers: ArraySlice<String> { identifiers.dropFirst(Self.shownIdentifiers) }

    public struct Location: Sendable, Equatable, Identifiable {
        public let id: Int
        public let path: String?
        public let version: String?
        /// Of an outdated cask or app, and of each package when the row
        /// joins several.
        public let package: String?
        public let latest: String?
        public var fixed: String? = nil
        public var fixedMajor = false
        public let command: String?
        public let commandUnavailable: String?
        let unavailableReasons: [FindingsDocument.Reason]?
        var commandNote: String? = nil
        var noteReasons: [FindingsDocument.Reason]? = nil
        var pinnedBy: [FindingsDocument.Pin]? = nil
    }

    /// What could go instead of being updated, each once: a row can join
    /// many findings of one formula or runtime.
    public let removals: [Removal]

    /// A way out apart from the fix, so it is not told as part of a place.
    public struct Removal: Sendable, Equatable {
        let unneeded: FindingsDocument.Unneeded
        /// The places it is about, when it is not all of them.
        public let paths: [String]
        public var command: String? { unneeded.command?.text }
        /// The shell's history can say whether it is used: of a formula, not
        /// of a repo, nor of a Node.js release among several.
        public var historyHelps: Bool { unneeded.reasons?.contains { $0.code.hasPrefix("unneeded_formula") } ?? false }
    }

    public init(_ row: Row) {
        self.row = row
        let f = row.finding
        func list(_ of: (FindingsDocument.Finding) -> [FindingsDocument.Location]) -> [Location] {
            row.findings.flatMap { f in of(f).map { (row.also.isEmpty ? $0.package : f.package, $0) } }.enumerated().map { i, p in
            let (package, l) = p
            return Location(id: i, path: l.path, version: l.version, package: package, latest: l.latest,
                     fixed: l.fixed, fixedMajor: l.fixedMajor == true, command: l.command?.text, commandUnavailable: l.commandUnavailable,
                     unavailableReasons: l.unavailableReasons,
                     commandNote: l.commandNote, noteReasons: l.noteReasons, pinnedBy: l.pinnedBy)
        } }
        locations = list { $0.places(on: row.machine) + $0.pastPlaces(on: row.machine) }
        testLocations = list { $0.testPlaces(on: row.machine) }
        identifiers = f.identifiers
        removals = Self.removals(row.findings.flatMap { $0.places(on: row.machine) })
    }

    static func removals(_ places: [FindingsDocument.Location]) -> [Removal] {
        var said: [FindingsDocument.Unneeded] = []
        for u in places.compactMap(\.unneeded) where !said.contains(u) { said.append(u) }
        return said.map { u in
            let its = places.filter { $0.unneeded == u }
            var seen = Set<String>()
            return Removal(unneeded: u, paths: its.count == places.count ? [] : its.compactMap(\.path).filter { seen.insert($0).inserted })
        }
    }

    /// Every command of the machine, one per line, for "Copy all".

    /// A malicious or KEV mute from the CLI that waits for the app.
    public var pendingConfirmation: Bool { row.finding.decision?.pendingConfirmation == true }

    /// Reading the Mac again says nothing new of what is no longer there.
    public var canCheck: Bool { !row.finding.past }

    /// Mute and accept risk are for open findings; resolved ones only show.
    public var canDecide: Bool { row.finding.state == "open" }

    /// The decision "Warn me again…" undoes. One that waits for
    /// confirmation has its own "Revoke".
    public var undoable: FindingsDocument.Decision? {
        ["muted", "accepted"].contains(row.finding.state) && !pendingConfirmation ? row.finding.decision : nil
    }
}

/// The "Mute" dialog: one dialog, two
/// decisions. A mute has a review date and comes back that day; accepting
/// the risk has none. An urgent finding can only be muted, for at most 30
/// days.
public struct MuteForm: Sendable, Equatable {
    public enum Action: String, Sendable, CaseIterable { case mute, acceptRisk }

    /// One, or every finding of a row that joins several: they are decided
    /// together, each with its own decision.
    public let findingIDs: [String]
    public let urgent: Bool
    public var action: Action = .mute
    public var reason: String = ""
    public var days: Int

    public init(row: Row) { self.init(row.findings) }
    public init(finding: FindingsDocument.Finding) { self.init([finding]) }

    private init(_ findings: [FindingsDocument.Finding]) {
        findingIDs = findings.map(\.id)
        urgent = findings.contains { $0.level == .urgent }
        days = 30
    }

    /// The review dates offered, in days from today.
    public var dayChoices: [Int] { urgent ? [7, 14, 30] : [30, 90] }

    public var canAcceptRisk: Bool { !urgent }

    public var isValid: Bool {
        let r = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        return !r.isEmpty && r.count <= Engine.reasonMax && (action == .mute || canAcceptRisk)
    }

    /// The review date, `days` after today in the user's calendar.
    public func until(now: Date, calendar: Calendar = .current) -> DateComponents {
        let d = calendar.date(byAdding: .day, value: days, to: now) ?? now
        return calendar.dateComponents([.year, .month, .day], from: d)
    }

    public func invocation(_ engine: Engine, finding findingID: String, now: Date, calendar: Calendar = .current) throws -> Invocation {
        switch action {
        case .mute: return try engine.mute(finding: findingID, until: until(now: now, calendar: calendar), reason: reason)
        case .acceptRisk: return try engine.acceptRisk(finding: findingID, reason: reason)
        }
    }

    /// The same decision as a terminal line: the dialog does nothing the
    /// CLI does not. Display only; the app never runs it.
    /// `command` is Engine.terminalName.
    public func terminal(_ command: String = "heedguard", now: Date, calendar: Calendar = .current) -> String {
        let r = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        var parts: [String] = []
        switch action {
        case .mute:
            let u = until(now: now, calendar: calendar)
            parts += ["--until", String(format: "%04d-%02d-%02d", u.year ?? 0, u.month ?? 0, u.day ?? 0)]
        case .acceptRisk:
            parts.append("--accept-risk")
        }
        parts += ["--reason", r.isEmpty ? "'…'" : shellQuote(r)]
        return findingIDs.map { ([command, "mute", $0] + parts).joined(separator: " ") }.joined(separator: " &&\n")
    }
}

/// Single quotes, with any single quote inside closed, escaped and opened
/// again: what a POSIX shell reads back as the same text.
func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: #"'\''"#) + "'"
}

extension PanelText {
    /// The detail's facts line: installed and fixed versions, severity and
    /// when it was first seen.
    public func facts(_ d: FindingDetail) -> String {
        let f = d.row.finding
        var parts: [String] = []
        if f.past {
            // Not installed: its versions are with each place.
        } else if let v = d.row.version { parts.append(l("fact.installed", v)) }
        if !f.past, d.row.versions.count > 1 { parts.append(l("fact.installed_many", d.row.versions.count)) }
        if f.fix?.status == "available" {
            switch d.row.fixed {
            case .one(let v): parts.append(l("fact.fixed_in", v))
            case .varies: parts.append(l("fact.fixed_varies"))
            case .none: break
            }
        }
        if let e = f.ecosystem, f.fix?.status != "available" { parts.append(l("fact.ecosystem", e)) }
        if let s = f.severity?.text, ["CRITICAL", "HIGH", "MODERATE", "LOW"].contains(s) {
            parts.append(l("fact.severity", l("severity.\(s)")))
        }
        if let t = f.firstSeen { parts.append(l("fact.detected", day(t))) }
        return parts.joined(separator: " · ")
    }

    /// A location's version and the one that fixes it ("5.0.12 → 5.4.16"),
    /// told when it is another major version.
    public func versions(_ loc: FindingDetail.Location) -> String? {
        guard let v = loc.version, loc.latest == nil else { return nil }
        guard let fixed = loc.fixed else { return v }
        return "\(v) → \(fixed)" + (loc.fixedMajor ? " · " + l("location.major") : "")
    }

    /// What "Check again" found.
    public func check(_ o: CheckOutcome) -> String {
        switch o {
        case .fixed: l("check.fixed")
        case .stillOpen(let places) where places.count > 1:
            // Each place is fixed on its own: say which are left.
            l("check.still_open_in", places.count,
              places.prefix(3).joined(separator: ", ") + (places.count > 3 ? " " + l("check.and_more", places.count - 3) : ""))
        case .stillOpen: l("check.still_open")
        case .decided: l("check.decided")
        case .gone: l("check.gone")
        }
    }

    /// An outdated cask or app in the detail: name, installed and latest.
    public func outdated(_ loc: FindingDetail.Location) -> String? {
        guard let name = loc.package else { return nil }
        guard let v = loc.version, let latest = loc.latest else { return name }
        return "\(name) \(v) → \(latest)"
    }

    /// The dialog's title: "Mute tar 6.2.0 · CVE-2026-90005".
    public func muteTitle(_ form: MuteForm, row: Row) -> String {
        let what = title(row)
        return form.action == .mute ? l("mute.title", what) : l("mute.title_accept", what)
    }

    public func muteDays(_ n: Int) -> String { l("count.days", n) }

    /// "Comes back on 8 Jan 2027."
    public func muteUntil(_ form: MuteForm, now: Date) -> String {
        let u = form.until(now: now)
        let date = Calendar.current.date(from: u) ?? now
        return form.urgent ? l("mute.until_urgent", day(date)) : l("mute.until", day(date))
    }

    /// A date in the user's language, without the time.
    func day(_ t: Date) -> String {
        let f = DateFormatter()
        f.locale = l.locale
        f.dateStyle = .medium
        f.timeStyle = .none
        return f.string(from: t)
    }

    /// A resolved or muted finding's title, as its row would say it.
    public func title(_ f: FindingsDocument.Finding) -> String {
        Panel.rows(f).first.map(title) ?? (f.package ?? f.check ?? f.id)
    }

    /// What undoing a decision does, for its dialog: a muted repo comes
    /// back whole.
    public func undoQuestion(_ d: FindingsDocument.Decision, _ r: Row) -> (title: String, text: String) {
        if let repo = d.repo { return (l("unmute.title_repo", tildePath(repo)), l("unmute.text_repo")) }
        return (l("unmute.title", title(r)), d.action == "accept_risk" ? l("unmute.text_accepted") : l("unmute.text"))
    }

    /// Why the dialog cannot be confirmed yet, beside its button.
    public func missing(_ form: MuteForm) -> String? {
        form.reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? l("mute.reason_missing") : nil
    }

    /// The line under a muted row: until when, or that the risk was accepted.
    public func decision(_ r: Row) -> String {
        guard let d = r.finding.decision else { return "" }
        if d.action == "accept_risk" { return l("row.accepted") }
        return d.until.map { l("row.muted_until", $0) } ?? ""
    }

}

/// What a finding is after "Check again" ran a scan: the detail says it
/// in place, so a fix the user just ran does not stay on screen.
public enum CheckOutcome: Sendable, Equatable {
    /// Still open, with where it is left: a repo's name, or the folder
    /// of anything else, home as ~.
    case stillOpen([String])
    case fixed, decided, gone

    public var isStillOpen: Bool {
        if case .stillOpen = self { return true }
        return false
    }

    /// The findings of a row: still open while one is, else what the first
    /// one says that is not gone.
    public init(_ ids: [String], in doc: FindingsDocument?) {
        let all = ids.map { CheckOutcome($0, in: doc) }
        var seen = Set<String>()
        let places = all.flatMap { o -> [String] in if case .stillOpen(let p) = o { p } else { [] } }.filter { seen.insert($0).inserted }
        self = all.contains(where: \.isStillOpen) ? .stillOpen(places) : all.first { $0 != .gone } ?? .gone
    }

    /// The finding `id` as `doc`, read after the scan, has it.
    public init(_ id: String, in doc: FindingsDocument?) {
        guard let doc, let f = doc.findings.first(where: { $0.id == id }) else { self = .gone; return }
        switch f.state {
        case "resolved": self = .fixed
        case "open":
            var seen = Set<String>()
            let places = f.places().compactMap { loc -> String? in
                let site = doc.sites.first { $0.id == loc.site }
                var p: String
                if let site, site.kind == "repo" || site.kind == "server" {
                    p = site.name
                } else if let path = loc.path {
                    p = (path as NSString).deletingLastPathComponent
                    let home = NSHomeDirectory()
                    if p.hasPrefix(home + "/") { p = "~" + p.dropFirst(home.count) }
                } else {
                    return nil
                }
                if loc.machine != "local" && site?.kind != "server" { p = loc.machine + ":" + p }
                return seen.insert(p).inserted ? p : nil
            }
            self = .stillOpen(places)
        default: self = .decided
        }
    }
}
