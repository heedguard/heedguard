import Foundation

/// What the keyboard can focus in the panel's list
/// (Accessibility): the verdict, each row or group, and each folded row.
/// Tab and Shift-Tab go through them and the footer; ↑ and ↓ go from one
/// to the next in this order.
public enum FocusTarget: Hashable, Sendable {
    case verdict
    /// A row or a site's group, by its ID.
    case item(String)
    /// A folded row, by `PanelFocus.fold(_:_:)`.
    case fold(String)
    /// "Show more" under an open fold, by the fold's ID.
    case more(String)
}

/// The lists of the panel as they are drawn, and the order the keyboard
/// goes through them. The view draws from the same lists, so ↑ and ↓
/// never skip or invent a line.
public enum PanelFocus {
    /// How many rows of a fold show before "Show more".
    public static let pageSize = 50

    /// A machine's lists under its urgents, each with its name: warnings,
    /// informational, background and test data.
    public static func lists(_ g: MachineGroup) -> [(name: String, rows: [Row])] {
        [("warning", g.warning), ("info", g.info.filter { !$0.background }),
         ("background", g.info.filter(\.background)), ("test_data", g.testData)]
    }

    /// The ID of a machine's folded row: one of its lists, or
    /// "not_verifiable". Resolved and muted have their own.
    public static func fold(_ machine: String, _ list: String) -> String { "\(machine)/\(list)" }
    public static let resolved = "resolved"
    public static let muted = "muted"

    /// How long the panel stays closed before it opens on the list again,
    /// and not where it was left.
    public static let resetAfter: TimeInterval = 5 * 60

    /// Whether the panel, hidden since `hidden`, opens on the list.
    public static func resets(hidden: Date?, now: Date) -> Bool {
        hidden.map { now.timeIntervalSince($0) >= resetAfter } ?? false
    }

    /// Every focusable line, top to bottom. `open` holds the folds that are
    /// open, and `shown` how many rows each shows when it is not the page.
    public static func order(_ p: Panel, sites: [FindingsDocument.Site], open: Set<String>,
                             shown: [String: Int] = [:], text: PanelText) -> [FocusTarget] {
        var out: [FocusTarget] = [.verdict]
        func page(_ id: String, _ items: [ListItem]) {
            let n = shown[id] ?? pageSize
            out += items.prefix(n).map { .item($0.id) }
            if items.count > n { out.append(.more(id)) }
        }
        for g in p.machines {
            out += g.urgent.map { .item($0.id) }
            for (name, rows) in lists(g) where !rows.isEmpty {
                // Gathered only when it shows.
                func items() -> [ListItem] { FindingGroup.items(rows, sites: sites, list: name, text: text) }
                // Warnings are open unless an urgent folds them.
                if name == "warning" && !p.warningsFolded {
                    out += items().map { .item($0.id) }
                    continue
                }
                let id = fold(g.id, name)
                out.append(.fold(id))
                if open.contains(id) { page(id, items()) }
            }
            if !g.notVerifiable.isEmpty { out.append(.fold(fold(g.id, "not_verifiable"))) }
        }
        if !p.resolved.isEmpty { out.append(.fold(resolved)) }
        if !p.muted.isEmpty {
            out.append(.fold(muted))
            if open.contains(muted) { page(muted, p.muted.map { .row($0) }) }
        }
        return out
    }

    /// The line `by` steps from `current` (↑ is -1, ↓ is 1). It stays put at
    /// either end, and starts at the top when nothing in the list has focus.
    public static func step(_ order: [FocusTarget], from current: FocusTarget?, by: Int) -> FocusTarget? {
        guard let c = current, let i = order.firstIndex(of: c) else { return order.first }
        return order[min(max(i + by, 0), order.count - 1)]
    }
}
