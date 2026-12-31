import HeedGuardKit
import SwiftUI

/// A finding's detail, in place of the list: every location
/// with its command, the advisory IDs to copy, and "Mute…".
struct DetailView: View {
    @ObservedObject var model: AppModel
    let detail: FindingDetail
    @Binding var page: PanelView.Page
    /// "Back": to the list, or to the group it was opened from.
    let back: () -> Void
    @State var settling = false
    @State var settleFailure: String?
    @State private var showTests = false
    @State private var showIdentifiers = false

    private var t: PanelText { model.text }
    private var row: Row { detail.row }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                BackButton(back: back)
                Spacer()
                LevelGlyph(level: row.level)
                Text(t.level(row.level)).font(.caption.weight(.semibold))
            }
            .padding(12)
            Divider()
            FittedScroll(maxHeight: 520) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(t.title(row)).font(.headline).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    let d = t.detail(row)
                    if !d.isEmpty { Text(d).fixedSize(horizontal: false, vertical: true) }
                    let facts = t.facts(detail)
                    if !facts.isEmpty { Text(facts).font(.caption).foregroundStyle(.secondary) }
                    if detail.pendingConfirmation, let id = row.finding.decision?.id {
                        pending(id)
                    }
                    if detail.undoable != nil { Text(t.decision(row)).font(.callout.weight(.medium)) }
                    if detail.undoable != nil, let f = settleFailure {
                        Text(f).font(.callout).foregroundStyle(Color.urgent).fixedSize(horizontal: false, vertical: true)
                    }
                    if let e = t.explanation(row.finding), !fixedHere { explanation(e) }
                    if !detail.identifiers.isEmpty { identifiers }
                    locations
                    if !fixedHere { RemovalSection(model: model, removals: detail.removals) }
                }
                .padding(14)
            }
            Divider()
            actions
        }
    }

    /// What it means and why it has its level, in our own words.
    private func explanation(_ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L("detail.explanation")).font(.caption.weight(.semibold))
            Text(text).font(.callout).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Copyable text, read character by character. The link to its official
    /// page is built by `AdvisoryLink` from a fixed template, never taken
    /// from the advisory.
    private var identifiers: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L("detail.identifiers")).font(.caption.weight(.semibold))
            ForEach(detail.mainIdentifiers, id: \.self) { identifier($0) }
            if !detail.otherIdentifiers.isEmpty {
                let label = L("detail.more_identifiers", detail.otherIdentifiers.count)
                DetailFold(label: label, text: t, open: $showIdentifiers)
                if showIdentifiers { ForEach(detail.otherIdentifiers, id: \.self) { identifier($0) } }
            }
        }
    }

    private func identifier(_ id: String) -> some View {
        HStack(spacing: 4) {
            Text(id).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                .accessibilityTextContentType(.sourceCode)
                .speechSpellsOutCharacters()
            CopyButton(model: model, text: id)
            Spacer()
            if let url = AdvisoryLink.url(for: id) {
                Button {
                    NSWorkspace.shared.open(url)
                } label: {
                    Label(L("action.open_advisory"), systemImage: "arrow.up.right.square")
                        .labelStyle(.titleAndIcon)
                }
                .buttonStyle(.link)
                .pointingHand()
                .font(.caption)
                .help(L("action.open_advisory_help", id))
                .accessibilityLabel(L("action.open_advisory_help", id))
            }
        }
    }

    private var locations: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(row.also.isEmpty ? L("detail.locations", detail.locations.count) : L("detail.packages", detail.locations.count)).font(.caption.weight(.semibold))
            if let label = t.commandLabel(detail) { Text(label).font(.caption.weight(.medium)) }
            // A line between locations: each has its path, versions and
            // command, and long lists run together without it.
            ForEach(detail.locations) { loc in
                if loc.id != detail.locations.first?.id { Divider() }
                place(loc)
            }
            if !detail.testLocations.isEmpty {
                let label = t.foldedTestData(detail.testLocations.count)
                DetailFold(label: label, text: t, open: $showTests)
                if showTests {
                    ForEach(detail.testLocations) { loc in
                        Divider()
                        place(loc)
                    }
                }
            }
        }
    }

    private func place(_ loc: FindingDetail.Location) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            if let o = t.outdated(loc) {
                Text(o).font(.caption)
            } else if let p = loc.path, !p.isEmpty {
                Text(p).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let v = t.versions(loc) {
                Text(v).font(.caption).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let c = t.command(loc) { CommandBlock(model: model, command: c, lines: 6) }
            if loc.command == nil, let why = t.unavailable(loc, in: detail) {
                Text(why).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let note = t.note(loc) { CommandNote(text: note) }
            // What would install it again.
            if let pins = t.pins(loc) {
                Text(pins).font(.caption).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// "Check again" scans and says here what it found; it is not the
    /// primary action: running the fix is the user's.
    private var actions: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let c = model.lastCheck, c.id == row.finding.id {
                Label(t.check(c.outcome), systemImage: c.outcome.isStillOpen ? "exclamationmark.circle" : "checkmark.shield")
                    .font(.callout)
                    .foregroundStyle(c.outcome.isStillOpen ? Color.primary : Color.green)
                    .fixedSize(horizontal: false, vertical: true)
            }
            // One line: "Check again" on the left; "…" (Claude and the
            // prompt for any assistant) and the decision on the right.
            footer
        }
        .padding(10)
    }

    private var footer: some View {
        HStack {
            if detail.canCheck {
                Button { model.check(row) } label: {
                    BusyLabel(title: model.checking == row.finding.id ? L("action.checking") : L("action.check_again"),
                              busy: model.checking == row.finding.id)
                }
                .disabled(model.scanning != .idle || model.engine == nil || fixedHere)
                .keyboardShortcut("r")
                .fixedSize()
            }
            Spacer(minLength: 8)
            if detail.canDecide && !fixedHere && !row.finding.locations.isEmpty {
                ClaudeMenu(model: model, subject: { .finding(ClaudeSend(row)) }, copyOnly: row.finding.kind == "malicious") {
                    page = .claude(row)
                }
            }
            if detail.canDecide && !fixedHere {
                Button(L("action.mute")) { page = .mute(row) }.fixedSize()
            } else if let d = detail.undoable {
                Button(L("action.unmute")) { undo(d) }.disabled(settling || model.engine == nil).fixedSize()
            }
        }
    }

    /// A malicious or KEV mute from the terminal: it does not count until
    /// the user confirms it here; if it was not them, it is revoked.
    private func pending(_ id: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(L("detail.pending")).font(.callout).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button(L("detail.confirm_mute")) { settle(id, confirm: true) }
                    .disabled(settling || model.engine == nil)
                Button(L("detail.revoke_mute")) { settle(id, confirm: false) }
                    .disabled(settling || model.engine == nil)
            }
            if let f = settleFailure {
                Text(f).font(.callout).foregroundStyle(Color.urgent).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// "Warn me again…" ends a mute or an accepted risk. Cancel is
    /// the default button.
    private func undo(_ d: FindingsDocument.Decision) {
        let q = t.undoQuestion(d, row)
        let a = NSAlert()
        a.messageText = q.title
        a.informativeText = q.text
        a.addButton(withTitle: L("action.cancel"))
        a.addButton(withTitle: L("unmute.confirm"))
        NSApp.activate(ignoringOtherApps: true)
        if a.runModal() == .alertSecondButtonReturn { settle(d.id, confirm: false) }
    }

    private func settle(_ id: String, confirm: Bool) {
        settling = true
        Task {
            settleFailure = await model.settle(id, confirm: confirm)
            settling = false
        }
    }

    /// The last check found it fixed: nothing left to do on it.
    private var fixedHere: Bool {
        guard let c = model.lastCheck, c.id == row.finding.id else { return false }
        return !c.outcome.isStillOpen
    }
}

/// The other way out: removing it instead of updating it. A section of its
/// own, after the fix, so that nobody takes its command for part of it.
struct RemovalSection: View {
    @ObservedObject var model: AppModel
    let removals: [FindingDetail.Removal]

    private var t: PanelText { model.text }

    var body: some View {
        if !removals.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Divider().padding(.vertical, 4)
                Text(L("detail.unneeded")).font(.caption.weight(.semibold))
                // Before the command, to be read before copying it.
                if model.shellHistory == false, removals.contains(where: \.historyHelps) { historyOff }
                ForEach(Array(removals.enumerated()), id: \.offset) { _, r in
                    if let p = t.paths(r) {
                        Text(p).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Text(t.unneeded(r)).font(.caption).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    if let c = r.command { CommandBlock(model: model, command: c, lines: 6) }
                }
            }
        }
    }

    /// Orange, like the notes of what macOS does not allow: something that
    /// can be turned on is missing. No title, to weigh less than the finding.
    private var historyOff: some View {
        HeaderCard(symbol: "clock.arrow.circlepath", tint: .orange, outset: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Text(L("history.off")).font(.caption).fixedSize(horizontal: false, vertical: true)
                Button(L("history.turn_on")) { model.windows.showSettings(.folders) }.controlSize(.small)
            }
        }
        .padding(.bottom, 2)
    }
}

/// What may stop a command that would not say so.
struct CommandNote: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle").font(.caption)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A folded part of the detail: a line that opens it in place.
struct DetailFold: View {
    let label: String
    let text: PanelText
    @Binding var open: Bool

    var body: some View {
        Button { open.toggle() } label: {
            HStack(spacing: 6) {
                Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                    .rotationEffect(.degrees(open ? 90 : 0))
                Text(label).font(.caption)
                Spacer(minLength: 0)
            }
            .foregroundStyle(.secondary).contentShape(Rectangle())
        }
        .buttonStyle(.plain).pointingHand()
        .accessibilityLabel(text.fold(label, open: open))
    }
}
