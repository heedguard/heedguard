import Foundation

/// What the menu bar panel shows, derived from findings.json at a given time.
/// The engine decides levels, the verdict and what
/// moves the icon; this only arranges it. The UI layer turns it into views
/// and text (`PanelText`).
public struct Panel: Sendable {
    /// The four states of the panel and `scanning`, which only the menu bar
    /// shows (`Icon.shown`).
    public enum Icon: String, Sendable { case clear, warning, urgent, stale, scanning }

    public enum Verdict: Equatable, Sendable {
        /// `urgent` and `warning` count the rows that move the icon.
        case attention(urgent: Int, warning: Int)
        /// Nothing open, muted or accepted.
        case nothingAffects
        /// Nothing that needs doing, but something muted, accepted or
        /// informational is still there.
        case nothingPending
        /// No findings.json yet: the first scan has not finished.
        case firstScan
    }

    public let icon: Icon
    public let verdict: Verdict
    /// Set when the data is out of date: the time of the oldest part that
    /// made it so (the advisories or a machine's inventory).
    public let staleSince: Date?
    /// Which part is out of date, for its row in the header: the
    /// machine read longest ago, and whether the advisories are.
    public let staleMachine: StaleMachine?
    public let advisoriesStale: Bool
    /// When the advisories were last updated; nil when it is not known.
    public let advisoriesAt: Date?
    public let summary: Summary
    public let machines: [MachineGroup]
    /// Folded under the machines; machine headers do not count them.
    public let infoCount: Int
    public let notVerifiableCount: Int
    /// Open findings that do not move the icon although their level is
    /// warning: known before the first scan or in inactive repos.
    public let backgroundCount: Int
    /// With any urgent row, warnings fold under the urgents of each machine.
    public let warningsFolded: Bool
    public let resolved: [ResolvedRow]
    public let muted: [Row]
    /// A newer HeedGuard, in a row of its own: nothing is wrong with the
    /// installed one, so it is in no list, count or verdict.
    public let newRelease: NewRelease?
}

/// A newer release of HeedGuard.
public struct NewRelease: Equatable, Sendable {
    public let version: String
    public let command: String?
    /// Why there is no command, when the engine said.
    let commandUnavailable: String?
    let unavailableReasons: [FindingsDocument.Reason]?

    init?(_ f: FindingsDocument.Finding) {
        guard f.isNewRelease, let at = f.locations.first, let latest = at.latest else { return nil }
        version = latest
        command = at.command?.text
        commandUnavailable = at.commandUnavailable
        unavailableReasons = at.unavailableReasons
    }
}

/// A machine whose inventory is out of date. No name is this Mac.
public struct StaleMachine: Equatable, Sendable {
    public let name: String?
    public let since: Date?
}

/// The line under the verdict. Not verifiable, muted and accepted are always
/// there when non-zero: they never vanish into the verdict.
public struct Summary: Equatable, Sendable {
    public let lastScan: Date?
    public let packages: Int
    public let machines: Int
    public let notVerifiable: Int
    public let muted: Int
    public let accepted: Int
}

public struct MachineGroup: Sendable, Identifiable {
    public let id: String
    public let name: String
    public let isLocal: Bool
    public let status: String
    /// Of a server: its distribution, why it could not be read, when
    /// it was last read in full, and the one command that fixes its
    /// findings, run inside it.
    public let distro: String?
    public let error: String?
    /// The class of `error`, for its text and its command.
    public let errorCode: String?
    public let scannedAt: Date?
    public let command: FindingsDocument.Command?
    /// Its inventory is over 48 h old.
    public let stale: Bool
    public let urgent: [Row]
    public let warning: [Row]
    /// Informational and background rows, shown when the fold opens.
    public let info: [Row]
    /// Rows only in test data, of any level, in a fold of their own.
    public let testData: [Row]
    public let notVerifiable: [FindingsDocument.NotVerifiable]

    /// The header counts urgents and warnings only.
    public var headerCount: Int { urgent.count + warning.count }

    /// A server the last scan could not read in full: its findings are
    /// those of its last full read.
    public var readFailed: Bool { !isLocal && status != "ok" }
}

public struct Row: Sendable, Identifiable, Equatable {
    public let id: String
    public let machine: String
    public let level: FindingsDocument.Level
    /// Its level is warning or urgent but it does not move the icon.
    public let background: Bool
    public let finding: FindingsDocument.Finding
    /// The versions on this machine, each once.
    public let versions: [String]
    /// What fixes the locations on this machine.
    public let fixed: FixedVersion
    /// The advisory to name in the row: one in KEV, else the first CVE or ID.
    public let advisoryID: String?
    /// Distinct fix commands on this machine, the first one shown.
    public internal(set) var commands: [String]
    /// Why there is no command, when the engine said.
    public let commandUnavailable: String?
    let unavailableReasons: [FindingsDocument.Reason]?
    /// The same advisory in the server's other packages: a distribution
    /// publishes one per source package, and the engine has a finding for
    /// each package built from it (vim, vim-common, xxd).
    public internal(set) var also: [Row] = []

    /// Every finding the row stands for.
    public var findings: [FindingsDocument.Finding] { [finding] + also.map(\.finding) }

    /// What "Copy command" copies: a line per package.
    public var copyText: String? {
        commands.isEmpty ? nil : also.isEmpty ? commands[0] : commands.joined(separator: "\n")
    }

    /// The version on this machine, when it has only one.
    public var version: String? { versions.count == 1 ? versions[0] : nil }

    /// A row without a command offers only "Mute until…".
    public var onlyMute: Bool { commands.isEmpty }

    /// By level, then what is worst inside it, then by name, so that two equal
    /// scans give the same order. The engine sorts the same way
    /// (findings.Sort). The panel's lists that are not urgent go by name
    /// first (FindingGroup.items).
    static func worstFirst(_ a: Row, _ b: Row) -> Bool {
        if a.level != b.level { return a.level < b.level }
        let (x, y) = (a.finding.gravity, b.finding.gravity)
        if x != y { return x < y }
        let (p, q) = (a.finding.package ?? "", b.finding.package ?? "")
        return p != q ? p < q : a.id < b.id
    }

    /// The rows with those of one advisory on one server joined in the first,
    /// when they say the same: level, versions and fix. `heedguard status`
    /// counts the same way (status.Rows).
    static func joined(_ rows: [Row]) -> [Row] {
        struct Same: Hashable {
            let machine: String, level: String, background: Bool, testData: Bool
            let advisories: [String], versions: [String], fixed: FixedVersion
            let fix: String?, command: Bool
        }
        var out: [Row] = []
        var place: [Same: Int] = [:]
        for r in rows {
            let f = r.finding
            guard r.machine != "local", f.kind == "advisory", f.state == "open", !f.advisories.isEmpty else { out.append(r); continue }
            let same = Same(machine: r.machine, level: r.level.rawValue, background: r.background, testData: r.testData,
                            advisories: f.advisories.map(\.id).sorted(), versions: r.versions, fixed: r.fixed,
                            fix: f.fix?.status, command: !r.commands.isEmpty)
            if let i = place[same] {
                out[i].also.append(r)
                out[i].commands += r.commands.filter { !out[i].commands.contains($0) }
            } else {
                place[same] = out.count
                out.append(r)
            }
        }
        return out
    }

    /// Every location is test data: it never moves the icon.
    public var testData: Bool { finding.levelReasons.contains("test_data") }
}

extension FindingsDocument.Finding {
    /// Only a newer HeedGuard. A withdrawn one that is installed is a
    /// finding like any other (level.NewRelease in the engine).
    var isNewRelease: Bool { check == "outdated:heedguard" && !levelReasons.contains("withdrawn_release") }

    /// Its place inside a level, worst first: malicious, exploited,
    /// exposed to the network, then by severity; without one, last.
    var gravity: Int {
        if kind == "malicious" { return 0 }
        if kev != nil { return 1 }
        if levelReasons.contains("exposed") { return 2 }
        return switch severity?.bucket {
        case "CRITICAL": 3
        case "HIGH": 4
        case "MODERATE": 5
        case "LOW": 6
        default: 7
        }
    }

    /// The identifier that names it: one in KEV, else the first CVE, else
    /// the first there is, Homebrew's own IDs last: they repeat the package
    /// and the one of the advisory they come from.
    var mainID: String? {
        kev?.ids?.first ?? aliases.first { $0.hasPrefix("CVE-") } 
            ?? (advisories.map(\.id) + aliases).first { !$0.hasPrefix("BREW-") } ?? advisories.first?.id ?? aliases.first
    }

    /// Every identifier once, those that matter first: in KEV, the
    /// one that names it, the one its severity comes from, its advisories,
    /// then the other CVEs and aliases.
    var identifiers: [String] {
        var seen = Set<String>()
        let first = (kev?.ids ?? []) + [mainID, severity?.from].compactMap { $0 }
        return (first + advisories.map(\.id) + aliases.filter { $0.hasPrefix("CVE-") } + aliases).filter { seen.insert($0).inserted }
    }

    /// The locations to fix on a machine, or on all: those that are not
    /// test data, unless every one is, and of those, the ones where it is
    /// still installed, unless none is.
    func places(on machine: String? = nil) -> [FindingsDocument.Location] {
        let real = realPlaces(on: machine)
        let installed = real.filter { $0.seenUntil == nil }
        return installed.isEmpty ? real : installed
    }

    private func realPlaces(on machine: String?) -> [FindingsDocument.Location] {
        let all = locations.filter { machine == nil || $0.machine == machine }
        let real = all.filter { $0.testData != true }
        return real.isEmpty ? all : real
    }

    /// Where it was installed, left out of `places` because it still is
    /// somewhere else.
    func pastPlaces(on machine: String? = nil) -> [FindingsDocument.Location] {
        let past = realPlaces(on: machine).filter { $0.seenUntil != nil }
        return places(on: machine).first?.seenUntil == nil ? past : []
    }

    /// A malicious package that is no longer installed anywhere.
    public var past: Bool { !locations.isEmpty && locations.allSatisfy { $0.seenUntil != nil } }

    /// A malicious package with an install script that may have run here.
    var mayHaveRunOnInstall: Bool { locations.contains { $0.seenUntil == nil && $0.install == "script" } }

    /// A malicious package that lockfiles name and no project has installed.
    var onlyInLockfiles: Bool { !locations.isEmpty && locations.allSatisfy { $0.seenUntil == nil && $0.install == "absent" } }

    /// The test data left out of `places`.
    func testPlaces(on machine: String? = nil) -> [FindingsDocument.Location] {
        let all = locations.filter { machine == nil || $0.machine == machine }
        let test = all.filter { $0.testData == true }
        return test.count == all.count ? [] : test
    }
}

/// The version that fixes some locations of a finding, named only when it
/// is the same for all: each installed branch has its own.
public enum FixedVersion: Sendable, Hashable {
    case none, one(String), varies

    init(_ locations: [FindingsDocument.Location], of fix: FindingsDocument.Fix?) {
        let published = Set(locations.compactMap(\.fixed))
        // Older files have only the finding's list.
        let all = published.isEmpty ? Set(fix?.versions ?? []) : published
        guard let v = all.first else { self = .none; return }
        let covers = published.isEmpty || locations.allSatisfy { $0.fixed != nil }
        self = all.count == 1 && covers ? .one(v) : .varies
    }
}

public struct ResolvedRow: Sendable, Identifiable, Equatable {
    public let id: String
    public let finding: FindingsDocument.Finding
    public let resolvedAt: Date
    /// A shield only for a fix the engine verified, never for an
    /// uninstalled malicious package.
    public let shield: Bool
}

/// When data counts as out of date.
public enum Staleness {
    public static let inventoryMaxAge: TimeInterval = 48 * 3600
    public static let advisoriesMaxAge: TimeInterval = 24 * 3600
}

/// How long a resolved finding stays in the panel.
public let resolvedKeep: TimeInterval = 30 * 86400

extension Panel {
    /// The panel for a findings document read at `now`; nil means there is
    /// none yet.
    public init(_ doc: FindingsDocument?, now: Date) {
        guard let doc else {
            self.init(icon: .stale, verdict: .firstScan, staleSince: nil,
                      staleMachine: nil, advisoriesStale: false, advisoriesAt: nil,
                      summary: Summary(lastScan: nil, packages: 0, machines: 0, notVerifiable: 0, muted: 0, accepted: 0),
                      machines: [], infoCount: 0, notVerifiableCount: 0, backgroundCount: 0,
                      warningsFolded: false, resolved: [], muted: [], newRelease: nil)
            return
        }

        // Out of date per machine: 48 h without inventory; 24 h without
        // advisories for all of them.
        var staleParts: [Date] = []
        var staleMachines = Set<String>()
        var oldest: (machine: StaleMachine, at: Date)?
        for m in doc.scan.machines {
            let t = m.scannedAt ?? .distantPast
            if now.timeIntervalSince(t) > Staleness.inventoryMaxAge {
                staleMachines.insert(m.id)
                staleParts.append(t)
                if t < oldest?.at ?? .distantFuture {
                    oldest = (StaleMachine(name: m.isLocal ? nil : m.name, since: m.scannedAt), t)
                }
            }
        }
        let advisoriesAt = doc.advisories.updatedAt ?? .distantPast
        let advisoriesStale = now.timeIntervalSince(advisoriesAt) > Staleness.advisoriesMaxAge
        if advisoriesStale { staleParts.append(advisoriesAt) }
        if doc.scan.machines.isEmpty, now.timeIntervalSince(doc.scan.finishedAt ?? .distantPast) > Staleness.inventoryMaxAge {
            staleParts.append(doc.scan.finishedAt ?? .distantPast)
            oldest = (StaleMachine(name: nil, since: doc.scan.finishedAt), .distantPast)
        }
        let staleSince = staleParts.min()

        // Rows per machine. A finding with locations on several machines
        // has a row on each.
        var rows: [String: [Row]] = [:]
        var muted: [Row] = []
        var resolved: [ResolvedRow] = []
        for f in doc.findings {
            // Having upgraded is no problem solved either: no shield.
            if f.isNewRelease, f.state == "open" || f.state == "resolved" { continue }
            switch f.state {
            case "open":
                for r in Self.rows(f) { rows[r.machine, default: []].append(r) }
            case "muted", "accepted":
                // A mute waiting for the app's confirmation still needs doing.
                if f.decision?.pendingConfirmation == true {
                    for r in Self.rows(f) { rows[r.machine, default: []].append(r) }
                } else {
                    muted.append(contentsOf: Self.rows(f).prefix(1))
                }
            case "resolved":
                if let at = f.resolvedAt, now.timeIntervalSince(at) <= resolvedKeep {
                    resolved.append(ResolvedRow(id: f.id, finding: f, resolvedAt: at,
                                                shield: f.resolution?.kind != "malicious_uninstalled"))
                }
            default:
                break // withdrawn: never in the panel
            }
        }

        let nvByMachine = Dictionary(grouping: doc.notVerifiable, by: \.machine)
        var known = doc.scan.machines
        for id in Set(rows.keys).union(nvByMachine.keys).subtracting(known.map(\.id)).sorted() {
            known.append(FindingsDocument.Machine(id: id, name: id, kind: id == "local" ? "mac" : "server",
                                                  scannedAt: nil, packages: nil, status: "ok", error: nil, errorCode: nil, distro: nil))
        }
        // A server's own site: one command for all its findings.
        var serverCommand: [String: FindingsDocument.Command] = [:]
        for s in doc.sites where s.kind == "server" {
            if let c = s.command, serverCommand[s.machine] == nil { serverCommand[s.machine] = c }
        }
        var groups = known.map { m -> MachineGroup in
            let rs = Row.joined((rows[m.id] ?? []).sorted(by: Row.worstFirst))
            return MachineGroup(
                id: m.id, name: m.name, isLocal: m.isLocal, status: m.status,
                distro: m.isLocal ? nil : m.distro, error: m.error, errorCode: m.errorCode, scannedAt: m.scannedAt,
                command: m.isLocal ? nil : serverCommand[m.id],
                stale: staleMachines.contains(m.id),
                urgent: rs.filter { !$0.testData && !$0.background && $0.level == .urgent },
                warning: rs.filter { !$0.testData && !$0.background && $0.level == .warning },
                info: rs.filter { !$0.testData && ($0.background || $0.level == .info) },
                testData: rs.filter(\.testData),
                notVerifiable: nvByMachine[m.id] ?? [])
        }
        // This Mac first, then servers by their worst level, then by name.
        func worst(_ g: MachineGroup) -> Int {
            !g.urgent.isEmpty ? 0 : !g.warning.isEmpty ? 1 : !g.info.isEmpty || !g.testData.isEmpty ? 2 : !g.notVerifiable.isEmpty ? 3 : 4
        }
        groups.sort { a, b in
            if a.isLocal != b.isLocal { return a.isLocal }
            if worst(a) != worst(b) { return worst(a) < worst(b) }
            return a.name < b.name
        }

        let urgent = groups.reduce(0) { $0 + $1.urgent.count }
        let warning = groups.reduce(0) { $0 + $1.warning.count }
        let info = groups.flatMap(\.info)
        let c = doc.summary.counts

        let icon: Icon
        let verdict: Verdict
        switch doc.summary.verdict {
        case .urgent:
            icon = .urgent // a known urgent wins, even over stale data
        case .warning:
            icon = staleSince == nil ? .warning : .stale
        case .clear:
            icon = staleSince == nil ? .clear : .stale
        }
        if urgent + warning > 0 {
            verdict = .attention(urgent: urgent, warning: warning)
        } else if info.isEmpty && groups.allSatisfy(\.testData.isEmpty) && c.muted == 0 && c.accepted == 0 && muted.isEmpty {
            verdict = .nothingAffects
        } else {
            verdict = .nothingPending
        }

        self.init(
            icon: icon, verdict: verdict, staleSince: staleSince,
            staleMachine: oldest?.machine, advisoriesStale: advisoriesStale, advisoriesAt: doc.advisories.updatedAt,
            summary: Summary(lastScan: doc.scan.finishedAt, packages: doc.summary.packages,
                             machines: doc.scan.machines.count, notVerifiable: doc.notVerifiable.count,
                             muted: c.muted, accepted: c.accepted),
            machines: groups,
            infoCount: info.filter { !$0.background }.count,
            notVerifiableCount: doc.notVerifiable.count,
            backgroundCount: info.filter(\.background).count,
            warningsFolded: urgent > 0,
            resolved: resolved.sorted { $0.resolvedAt > $1.resolvedAt },
            muted: muted,
            newRelease: doc.findings.first { $0.state == "open" && $0.isNewRelease }.flatMap(NewRelease.init))
    }

    /// One row per machine the finding is on.
    static func rows(_ f: FindingsDocument.Finding) -> [Row] {
        var machines: [String] = []
        for l in f.locations where !machines.contains(l.machine) { machines.append(l.machine) }
        if machines.isEmpty, let m = f.machine {
            machines = [m]
        }
        return machines.map { m in
            let locs = f.places(on: m)
            var commands: [String] = []
            var versions: [String] = []
            for l in locs {
                if let v = l.version, !versions.contains(v) { versions.append(v) }
                if let t = l.command?.text, !commands.contains(t) { commands.append(t) }
            }
            return Row(id: "\(f.id)@\(m)", machine: m, level: f.level,
                       background: f.level != .info && !f.countsForIcon,
                       finding: f, versions: versions, fixed: FixedVersion(locs, of: f.fix), advisoryID: f.mainID, commands: commands,
                       commandUnavailable: locs.first { $0.commandUnavailable != nil }?.commandUnavailable,
                       unavailableReasons: locs.first { $0.commandUnavailable != nil }?.unavailableReasons)
        }
    }
}
