import Foundation

/// What `heedguard check --json <advisory ID>` prints (docs/file-formats.md):
/// whether one advisory affects the user. The engine decides the
/// answer; the app only says it.
public struct AdvisoryCheck: Decodable, Sendable, Equatable {
    public enum Result: String, Decodable, Sendable {
        case unknown, affected, muted, undetermined
        case notAffected = "not_affected"
    }

    public struct Package: Decodable, Sendable, Equatable {
        public let machine: String
        public let ecosystem: String
        public let package: String
        public let version: String
    }

    public struct Answer: Decodable, Sendable, Equatable {
        public let result: Result
        public let reason: String
        public let machines: [String]?
        public let installed: [Package]?
        public let onlyFixed: [String]?

        enum CodingKeys: String, CodingKey { case result, reason, machines, installed, onlyFixed = "only_fixed" }
    }

    /// What the list of every CVE says of one that no advisory of this Mac
    /// names. The engine validated every field; it says nothing
    /// about whether it affects the user.
    public struct CVE: Decodable, Sendable, Equatable {
        public struct Product: Decodable, Sendable, Equatable {
            public let vendor: String?
            public let product: String
            public let versions: [String]?
            public let allVersions: Bool?
            public let moreVersions: Bool?

            enum CodingKeys: String, CodingKey {
                case vendor, product, versions, allVersions = "all_versions", moreVersions = "more_versions"
            }
        }

        public let rejected: Bool?
        public let published: Date?
        public let severity: String?
        public let score: Double?
        public let products: [Product]?
        public let moreProducts: Int?

        enum CodingKeys: String, CodingKey {
            case rejected, published, severity, score, products, moreProducts = "more_products"
        }
    }

    struct Query: Decodable, Sendable, Equatable { let advisory: String? }

    let query: Query
    public let scanAt: Date?
    public let advisoriesAt: Date?
    public let findings: [FindingsDocument.Finding]
    public let answer: Answer
    public let cve: CVE?

    enum CodingKeys: String, CodingKey {
        case query, scanAt = "scan_at", advisoriesAt = "advisories_at", findings, answer, cve
    }

    /// The ID asked for, as the engine validated it.
    public var id: String { query.advisory ?? "" }

    public static func read(_ json: String) throws -> AdvisoryCheck {
        let data = Data(json.utf8)
        _ = try checkSchema(data, kind: .check)
        return try engineDecoder().decode(AdvisoryCheck.self, from: data)
    }

    /// The findings the answer is about, one row per machine, worst first:
    /// the open ones when it affects, the muted ones when they all are.
    public var rows: [Row] {
        let states: [String]
        switch answer.result {
        case .affected: states = ["open"]
        case .muted: states = ["muted", "accepted"]
        default: return []
        }
        return findings
            .filter { states.contains($0.state) || (answer.result == .affected && $0.decision?.pendingConfirmation == true) }
            .flatMap(Panel.rows)
            .sorted { $0.level != $1.level ? $0.level < $1.level : $0.id < $1.id }
    }

    /// What to do to get a better answer.
    public enum Step: Sendable, Equatable { case update, scan }

    public func step(now: Date) -> Step? {
        switch (answer.result, answer.reason) {
        // An update brings neither the first list of CVEs nor a check for
        // what HeedGuard does not follow.
        case (.unknown, "not_covered"), (.unknown, "rejected"), (.unknown, "no_list"), (.unknown, "list_off"): return nil
        case (.unknown, _): return .update
        case (.undetermined, "stale"):
            // Old advisories are downloaded; a scan only reads this Mac.
            let old = advisoriesAt.map { now.timeIntervalSince($0) > Staleness.advisoriesMaxAge } ?? true
            return old ? .update : .scan
        case (.undetermined, "no_scan"), (.undetermined, "pending_scan"), (.undetermined, "not_read"): return .scan
        default: return nil
        }
    }

    // MARK: - What the user pastes

    /// How many IDs are asked at once: each one is a run of the engine.
    public static let idsMax = 20

    /// The advisory IDs in a text the user typed or pasted: a list, a
    /// message or the link to an advisory. The rest of the text is left out,
    /// and the engine validates each ID again.
    public static func ids(in text: String) -> [String] {
        let apart = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: ",;/?&=#()[]{}<>\"'`|*«»“”‘’"))
        var out: [String] = []
        for token in text.prefix(20_000).components(separatedBy: apart) {
            let id = token.trimmingCharacters(in: CharacterSet(charactersIn: ".:-_"))
            guard validID(id), !out.contains(where: { $0.caseInsensitiveCompare(id) == .orderedSame }) else { continue }
            out.append(id)
        }
        return out
    }

    /// The shape of an advisory ID: letters, then parts after hyphens. It
    /// has a digit, but for a GHSA, which may have none.
    static func validID(_ id: String) -> Bool {
        guard id.utf8.count <= 100, id.wholeMatch(of: /[A-Za-z]{2,16}(-[A-Za-z0-9._:]{1,40}){1,4}/) != nil else { return false }
        return id.contains { $0.isNumber } || id.uppercased().hasPrefix("GHSA-")
    }
}

extension Engine {
    /// Asks whether an advisory affects the user, without the network.
    public func check(advisory id: String) throws -> Invocation {
        guard AdvisoryCheck.validID(id) else { throw InvocationError.badID(id) }
        return Invocation(executable: executable, arguments: ["check", "--json", id])
    }
}

extension PanelText {
    static let checkReasons = ["not_in_copy", "not_installed", "version", "resolved", "withdrawn", "no_fix", "no_scan", "stale",
                               "not_read", "not_verifiable", "not_comparable", "pending_scan",
                               "not_covered", "rejected", "not_listed", "no_list", "list_off"]

    /// The answer in a few words.
    public func answer(_ c: AdvisoryCheck) -> String {
        switch c.answer.result {
        case .unknown:
            switch c.answer.reason {
            case "not_covered": l("check.not_covered")
            case "rejected": l("check.rejected")
            default: l("check.unknown")
            }
        case .notAffected: l("check.not_affected")
        case .affected: l("check.affected")
        case .muted: l("check.muted")
        case .undetermined: l("check.undetermined")
        }
    }

    /// Why, in one or two sentences; "" when the findings say it.
    public func answerReason(_ c: AdvisoryCheck) -> String {
        let a = c.answer
        guard Self.checkReasons.contains(a.reason) else { return "" }
        let machines = list((a.machines ?? []).map(machineInText))
        var text: String
        switch a.reason {
        case "resolved":
            let at = c.findings.compactMap(\.resolvedAt).max()
            text = at.map { l("check.reason.resolved", $0.formatted(Date.FormatStyle(date: .long, time: .omitted, locale: l.locale))) } ?? ""
        case "version", "no_fix", "not_comparable", "pending_scan": text = l("check.reason.\(a.reason)", packages(a.installed ?? []))
        case "not_read", "not_verifiable": text = l("check.reason.\(a.reason)", machines)
        default: text = l("check.reason.\(a.reason)")
        }
        if let only = a.onlyFixed, !only.isEmpty { text += " " + l("check.only_fixed", list(only)) }
        return text
    }

    /// What a CVE that cannot be checked is about: a line per product, its
    /// severity and its date.
    public func cveLines(_ c: AdvisoryCheck) -> [String] {
        guard let cve = c.cve, cve.rejected != true else { return [] }
        var out = (cve.products ?? []).map { p in
            let name = [p.vendor, p.product].compactMap { $0 }.joined(separator: " ")
            if p.allVersions == true { return l("cve.product", name, l("cve.all_versions")) }
            guard var v = p.versions, !v.isEmpty else { return name }
            if p.moreVersions == true { v.append(l("cve.other_versions")) }
            return l("cve.product", name, v.joined(separator: " · "))
        }
        if let n = cve.moreProducts, n > 0 { out.append(l("check.more", n)) }
        if let s = cve.severity, let score = cve.score, ["CRITICAL", "HIGH", "MODERATE", "LOW"].contains(s) {
            out.append(l("cve.severity", l("severity.\(s)"), score.formatted(.number.precision(.fractionLength(1)).locale(l.locale))))
        }
        if let d = cve.published {
            var style = Date.FormatStyle(date: .long, time: .omitted, locale: l.locale)
            style.timeZone = .gmt
            out.append(l("cve.published", d.formatted(style)))
        }
        return out
    }

    /// The dates the answer stands on: a "no" is only as good as them.
    public func answerDates(_ c: AdvisoryCheck, now: Date) -> String {
        [c.scanAt.map { l("summary.last_scan", relative($0, now: now)) } ?? l("summary.never"),
         c.advisoriesAt.map { l("check.advisories", relative($0, now: now)) }].compactMap { $0 }.joined(separator: " · ")
    }

    /// What VoiceOver says when an answer arrives.
    public func answerAnnouncement(_ c: AdvisoryCheck) -> String {
        ([c.id + ": " + answer(c) + ".", answerReason(c)] + cveLines(c).map { $0 + "." }).filter { !$0.isEmpty }.joined(separator: " ")
    }

    private func machineInText(_ id: String) -> String { id == "local" ? l("check.this_mac") : id }

    /// "lodash 4.17.21 on this Mac, curl 8.14.1 on web-01", three at most.
    private func packages(_ ps: [AdvisoryCheck.Package]) -> String {
        var parts = ps.prefix(3).map { l("check.package", $0.package, $0.version, machineInText($0.machine)) }
        if ps.count > 3 { parts.append(l("check.more", ps.count - 3)) }
        return list(parts)
    }

    /// "a, b and c", in the app's language.
    func list(_ s: [String]) -> String {
        let f = ListFormatter()
        f.locale = l.locale
        return f.string(from: s) ?? s.joined(separator: ", ")
    }
}
