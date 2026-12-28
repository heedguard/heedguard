import Foundation

/// A system notification, as the app posts it.
public struct UrgentNote: Equatable, Sendable {
    /// The request's identifier: a finding's or a decision's ID, so that
    /// the same notification never shows twice.
    public let id: String
    public let title: String
    public let body: String
}

/// What to notify after the engine wrote findings.json: each open
/// urgent finding that moves the icon, once. Who notifies and why is in
/// The engine starts a short-lived copy of the app that posts
/// them and quits, so they arrive with the app's name even when it is
/// closed.
public enum UrgentNotes {
    /// More new urgents than this at once go in one notification.
    public static let groupAbove = 3

    /// The notifications for urgents not yet in `notified`, and the set to
    /// keep: the urgents that still move the icon. One that was resolved or
    /// muted leaves it, so it is notified again if it comes back; one
    /// that stays open never is.
    public static func plan(_ doc: FindingsDocument?, notified: Set<String>, text t: PanelText)
        -> (notes: [UrgentNote], notified: Set<String>) {
        guard let doc else { return ([], notified) }
        let urgent = doc.findings.filter { $0.state == "open" && $0.level == .urgent && $0.countsForIcon }
        let fresh = urgent.filter { !notified.contains($0.id) }
        let keep = standing(doc, notified: notified).union(fresh.map(\.id))
        guard !fresh.isEmpty else { return ([], keep) }
        // One for the packages of an advisory, as the panel shows them.
        let joined = Row.joined(fresh.compactMap { Panel.rows($0).first })
        let hidden = Set(joined.flatMap(\.also).map(\.finding.id))
        let rows = Dictionary(joined.map { ($0.finding.id, $0) }, uniquingKeysWith: { a, _ in a })
        let shown = fresh.filter { !hidden.contains($0.id) }
        func title(_ f: FindingsDocument.Finding) -> String { rows[f.id].map(t.title) ?? t.title(f) }
        if shown.count > groupAbove {
            let titles = shown.prefix(groupAbove).map(title)
            var body = titles.joined(separator: "\n")
            body += "\n" + t.andMore(shown.count - groupAbove)
            return ([UrgentNote(id: fresh.map(\.id).sorted().joined(separator: ","),
                                title: t.notifyMany(shown.count), body: body)], keep)
        }
        return (shown.map { f in
            UrgentNote(id: f.id, title: t.notifyUrgent(title(f)), body: body(f, t))
        }, keep)
    }

    /// The notified urgents that still move the icon, also one whose mute
    /// waits for confirmation. Without findings.json nothing is known.
    public static func standing(_ doc: FindingsDocument?, notified: Set<String>) -> Set<String> {
        guard let doc else { return notified }
        return notified.intersection(doc.findings.filter { $0.level == .urgent && $0.countsForIcon }.map(\.id))
    }

    /// "An urgent finding was muted": always, whoever muted it.
    /// Nil when findings.json has no finding under that decision.
    public static func muted(_ doc: FindingsDocument?, decision: String, text t: PanelText) -> UrgentNote? {
        guard let f = doc?.findings.first(where: { $0.decision?.id == decision }) else { return nil }
        let until = f.decision?.action == "accept_risk" ? t.decisionText(accepted: true, until: nil)
            : t.decisionText(accepted: false, until: f.decision?.until)
        return UrgentNote(id: decision, title: t.notifyMuted(), body: [t.title(f), until].filter { !$0.isEmpty }.joined(separator: " · "))
    }

    /// Where it is and what to do, as the row's second line.
    static func body(_ f: FindingsDocument.Finding, _ t: PanelText) -> String {
        guard let r = Panel.rows(f).first else { return "" }
        return ([t.place(r) ?? t.thisMac()] + t.todo(r)).joined(separator: " · ")
    }
}

extension PanelText {
    func notifyUrgent(_ title: String) -> String { l("notify.urgent", title) }
    func notifyMany(_ n: Int) -> String { l("notify.urgent_many", n) }
    func notifyMuted() -> String { l("notify.muted") }
    func andMore(_ n: Int) -> String { l("activity.and_more", n) }
    func thisMac() -> String { l("machine.this_mac") }
    func decisionText(accepted: Bool, until: String?) -> String {
        accepted ? l("row.accepted") : until.map { l("row.muted_until", $0) } ?? ""
    }
}
