import HeedGuardKit
import SwiftUI

/// The panel under the menu bar icon: the
/// verdict, the findings by machine and the footer. The detail and the
/// mute dialog replace the list inside the same 360 pt panel.
struct PanelView: View {
    @ObservedObject var model: AppModel
    @State private var page = Page.list
    /// Where the urgent rows start and how much of the list shows, to say
    /// how many urgents are left below.
    @State private var urgentTops: [String: CGFloat] = [:]
    @State private var viewport: CGFloat = 0
    /// The keyboard's place in the list (Accessibility).
    @FocusState private var focus: FocusTarget?
    /// Open folds and how many rows each shows: kept here, not in each
    /// fold, so the keyboard order knows them (PanelFocus.order).
    @State private var openFolds: Set<String> = []
    @State private var shown: [String: Int] = [:]
    /// The line a detail or group was opened from, and the row of a group
    /// a detail was opened from: focus goes back to them.
    @State private var returnTo: FocusTarget?
    @State private var groupReturn: String?

    enum Page: Equatable {
        case list
        case group(FindingGroup)
        case detail(Row)
        case mute(Row)
        case claude(Row)
        case claudeGroup(FindingGroup)
        case check
    }

    /// The advisories asked about, and whether a detail was opened
    /// from them: "Back" returns there.
    @StateObject private var lookup = AdvisoryLookup()
    @State private var fromCheck = false

    /// The group a finding's detail was opened from: "Back" returns to it.
    @State private var parent: FindingGroup?

    /// When the panel was hidden, and whether a reason is half written.
    @State private var hidden: Date?
    @State private var drafting = false

    /// The panel's own height: the menu bar window grows with it but does
    /// not shrink by itself (WindowFitter).
    @State private var height: CGFloat = 0

    var body: some View {
        VStack(spacing: 0) {
            switch page {
            case .list:
                list
            case .group(let g):
                GroupView(model: model, group: currentGroup(g) ?? g, page: $page, initialFocus: groupReturn) { r in
                    parent = currentGroup(g) ?? g
                    groupReturn = r.id
                    page = .detail(r)
                }
            case .detail(let r):
                DetailView(model: model, detail: FindingDetail(current(r)), page: $page) {
                    if let p = parent { page = .group(p) } else { page = home }
                }
            case .mute(let r):
                MuteView(model: model, row: current(r), page: $page, drafting: $drafting)
            case .claude(let r):
                ClaudeView(model: model, subject: .finding(ClaudeSend(current(r))), back: .detail(r), page: $page)
            case .claudeGroup(let g):
                let now = currentGroup(g) ?? g
                ClaudeView(model: model, subject: .group(ClaudeGroup(now)), back: .group(now), page: $page)
            case .check:
                CheckView(model: model, lookup: lookup) { r in
                    fromCheck = true
                    page = .detail(r)
                } back: { page = .list }
            }
        }
        .background(TakesKeyFocus(visible: visibility))
        .frame(width: 360)
        // Large controls: few buttons, pressed often, as in Control Center.
        .controlSize(.large)
        .background(GeometryReader { g in Color.clear.preference(key: PanelHeight.self, value: g.size.height) })
        .onPreferenceChange(PanelHeight.self) { height = $0 }
        .background(WindowFitter(height: height))
        .onChange(of: model.document?.generatedAt) { _ in
            // A finding that left the list takes its page with it, unless
            // "Check again" is saying so in its detail.
            if case .detail(let r) = page, find(r) == nil, !isMuted(r), model.lastCheck?.id != r.finding.id && model.checking != r.finding.id {
                page = home
            }
            if case .mute(let r) = page, find(r) == nil { page = home }
            if case .claude(let r) = page, find(r) == nil { page = .list }
            if case .group(let g) = page, currentGroup(g) == nil { page = .list }
            if case .claudeGroup(let g) = page, currentGroup(g) == nil { page = .list }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            // The panel opens with the focus on the verdict.
            if case .list = page { setFocus(.verdict) }
        }
        .onChange(of: page) { p in
            if case .mute = p {} else { drafting = false }
            if case .list = p {
                parent = nil
                groupReturn = nil
                fromCheck = false
                setFocus(returnTo ?? .verdict)
            }
            if case .detail = p { return }
            model.lastCheck = nil
        }
    }

    /// After some minutes closed, the panel opens on the list, with its folds
    /// closed. A check under way and a half-written reason stay.
    private func visibility(_ visible: Bool) {
        guard visible else {
            if hidden == nil { hidden = Date() }
            return
        }
        model.setup.checkAgent(register: false)
        Task { await model.setup.checkNotifications() }
        model.setup.tellShellHistory()
        defer { hidden = nil }
        guard PanelFocus.resets(hidden: hidden, now: Date()), model.checking == nil, !drafting else { return }
        returnTo = nil
        openFolds = []
        shown = [:]
        if case .list = page { setFocus(.verdict) } else { page = .list }
    }

    private func find(_ r: Row) -> Row? {
        // The one that is left, when the first package of the row is fixed.
        let rows = model.panel.machines.flatMap { $0.urgent + $0.warning + $0.info + $0.testData }
        let ids = Set(r.findings.map(\.id))
        return rows.first { $0.id == r.id } ?? rows.first { $0.machine == r.machine && !ids.isDisjoint(with: $0.findings.map(\.id)) }
    }

    /// Where a detail goes back to.
    private var home: Page { fromCheck ? .check : .list }

    /// A row under "Muted": its detail can undo the decision.
    private func isMuted(_ r: Row) -> Bool { model.panel.muted.contains { $0.finding.id == r.finding.id } }

    private func showCheck() {
        returnTo = nil
        page = .check
    }

    /// The row as the last read of findings.json has it.
    private func current(_ r: Row) -> Row {
        find(r) ?? model.panel.muted.first { $0.finding.id == r.finding.id } ?? r
    }

    /// The lists of a machine, each with its name for the groups' IDs.
    private func lists(_ g: MachineGroup) -> [(name: String, rows: [Row])] { PanelFocus.lists(g) }

    // MARK: - Keyboard

    private var order: [FocusTarget] {
        PanelFocus.order(model.panel, sites: model.document?.sites ?? [], open: openFolds, shown: shown, text: t)
    }

    /// ↑ and ↓: the previous or next line of the list.
    private func move(_ by: Int) { focus = PanelFocus.step(order, from: focus, by: by) }

    /// Focus after the view is in place: set at once, it can land before
    /// the list is drawn and be lost.
    private func setFocus(_ f: FocusTarget) {
        DispatchQueue.main.async { focus = f }
    }

    private func open(_ r: Row) {
        returnTo = .item(r.id)
        page = .detail(r)
    }

    private func open(_ g: FindingGroup) {
        returnTo = .item(g.id)
        groupReturn = nil
        page = .group(g)
    }

    private func items(_ rows: [Row], _ list: String) -> [ListItem] {
        FindingGroup.items(rows, sites: model.document?.sites ?? [], list: list, text: t)
    }

    /// The group as the last read of findings.json has it; nil when it is
    /// gone (fixed, or down to one row).
    private func currentGroup(_ g: FindingGroup) -> FindingGroup? {
        for m in model.panel.machines {
            for (name, rows) in lists(m) {
                for case .group(let x) in items(rows, name) where x.continues(g) { return x }
            }
        }
        return nil
    }

    private var t: PanelText { model.text }

    // MARK: - List

    private var list: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            if let p = model.problem {
                Text(p).font(.callout).foregroundStyle(.secondary).padding(.horizontal, 14).padding(.bottom, 8)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            FittedScroll(maxHeight: 520, viewport: $viewport) {
                ScrollViewReader { proxy in
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(model.panel.machines) { g in machine(g) }
                        // Resolved and muted are of every machine: outside
                        // the boxes.
                        if !model.panel.machines.isEmpty && !(model.panel.resolved.isEmpty && model.panel.muted.isEmpty) {
                            Spacer().frame(height: 6)
                        }
                        if !model.panel.resolved.isEmpty { resolved }
                        if !model.panel.muted.isEmpty { muted }
                    }
                    .padding(.bottom, 6)
                    // The focused line is always in sight.
                    .onChange(of: focus) { f in
                        if let f, f != .verdict { proxy.scrollTo(f) }
                    }
                }
            }
            .onPreferenceChange(UrgentTops.self) { urgentTops = $0 }
            Divider()
            footer
        }
        // Escape in the list closes the panel.
        .onExitCommand { NSApp.keyWindow?.close() }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(alignment: .leading, spacing: 4) {
                Headline(panel: model.panel, text: t)
                if below > 0 {
                    Text(L("panel.more_below", below)).font(.caption.weight(.semibold))
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14).padding(.vertical, 4)
            .accessibilityElement(children: .combine)
            .keyItem(FocusTarget.verdict, focus: $focus, activate: {}, move: move, clickable: false)
            StatusRows(panel: model.panel, text: t, now: model.now,
                       run: HeaderRun(part: model.part, progress: model.running, enabled: model.scanning == .idle && model.engine != nil),
                       scan: { model.scan() }, update: { model.update() })
                .padding(.horizontal, 14)
            PermissionCard(model: model, setup: model.setup)
            ShellHistoryCard(model: model, setup: model.setup)
            if let r = model.newRelease {
                NewReleaseCard(model: model, release: r)
            }
        }
        .padding(.top, 10).padding(.bottom, 8)
    }

    /// Urgent rows that start below the visible part of the list.
    private var below: Int {
        guard viewport > 0 else { return 0 }
        return urgentTops.values.filter { $0 > viewport - 24 }.count
    }

    private var footer: some View {
        HStack {
            // ⌘, opens Settings from the panel.
            Color.clear.frame(width: 0, height: 0).shortcut(",") { model.windows.showSettings() }
            Spacer()
            Button { showCheck() } label: { Image(systemName: "magnifyingglass").frame(width: 22, height: 20).contentShape(Rectangle()) }
                .buttonStyle(.borderless)
                .keyboardShortcut("f")
                .accessibilityLabel(L("check.menu")).help(L("check.menu"))
            Menu {
                Button(L("check.menu")) { showCheck() }
                Button(L("activity.menu")) { model.windows.showActivity() }
                Button(L("settings.menu")) { model.windows.showSettings() }
                Divider()
                Button(L("limits.menu")) { NSWorkspace.shared.open(AdvisoryLink.limits) }
                Button(L("about.menu")) { model.windows.showAbout() }
                Button(L("uninstall.menu")) { Setup.confirmUninstall(model: model) }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .accessibilityLabel(L("action.more")).help(L("action.more"))
            Button(L("action.quit")) { confirmQuit() }
                .keyboardShortcut("q")
        }
        .padding(10)
    }

    /// Quitting stops the icon and its warnings: it is confirmed, with the
    /// safe choice as the default.
    private func confirmQuit() {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = L("quit.title")
        alert.informativeText = L("quit.message")
        alert.addButton(withTitle: L("quit.keep"))
        alert.addButton(withTitle: L("quit.confirm")).hasDestructiveAction = true
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() == .alertSecondButtonReturn {
            NSApplication.shared.terminate(nil)
        }
    }

    // MARK: - Machines

    /// Each machine is a box: its header (kind, name and counts) and
    /// everything found on it, so where one ends and the next begins is
    /// plain. System colors only: no color of its own.
    private func machine(_ g: MachineGroup) -> some View {
        // The rows keep their place in the panel: the box only frames them.
        VStack(alignment: .leading, spacing: 0) { machineContent(g).padding(.horizontal, -5) }
            .padding(.bottom, 4)
            .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.035)))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.primary.opacity(0.1), lineWidth: 0.5))
            .padding(.horizontal, 5).padding(.top, 6)
    }

    @ViewBuilder
    private func machineContent(_ g: MachineGroup) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 7) {
                Image(systemName: g.isLocal ? "laptopcomputer" : "server.rack")
                    .font(.subheadline).foregroundStyle(.secondary)
                    .frame(width: 20, alignment: .center)
                Text(t.machineName(g)).font(.headline)
                Spacer()
                if g.headerCount > 0 { Text(counts(g)).font(.caption).foregroundStyle(.secondary) }
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(t.heading(g))
            .accessibilityAddTraits(.isHeader)
            if let s = t.machineStatus(g, now: model.now) {
                Text(s).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, 27)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 14).padding(.top, 9).padding(.bottom, 7)
        Divider().padding(.horizontal, 14)
        VStack(alignment: .leading, spacing: 2) {
            ServerStep(model: model, group: g)
            if let c = g.command, g.headerCount > 0 {
                if let label = t.commandLabel(g) { Text(label).font(.caption.weight(.medium)) }
                // What it does, before the command.
                if let what = t.commandSummary(g) {
                    Text(what).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                CommandBlock(model: model, command: c.text, lines: 2)
            }
        }
        .padding(.horizontal, 14).padding(.top, 6).padding(.bottom, 4)

        ForEach(g.urgent) { r in
            row(r).background(GeometryReader { geo in
                Color.clear.preference(key: UrgentTops.self,
                                       value: [r.id: geo.frame(in: .named(FittedScroll<EmptyView>.space)).minY])
            })
        }
        ForEach(lists(g), id: \.name) { list in
            if !list.rows.isEmpty {
                // A server with one or two shows them: its command is
                // above, and says what they are.
                if list.name == "warning" && (!model.panel.warningsFolded || (!g.isLocal && g.headerCount <= 2)) {
                    ForEach(items(list.rows, list.name)) { item($0) }
                } else {
                    let id = PanelFocus.fold(g.id, list.name)
                    fold(id, foldLabel(list.name, list.rows.count)) { paged(id, items(list.rows, list.name)) }
                }
            }
        }
        if !g.notVerifiable.isEmpty {
            fold(PanelFocus.fold(g.id, "not_verifiable"), t.foldedNotVerifiable(g.notVerifiable.count)) {
                ForEach(Array(g.notVerifiable.enumerated()), id: \.offset) { _, nv in
                    let s = t.notVerifiable(nv)
                    TwoLines(title: s.title, detail: s.detail).padding(.horizontal, 14).padding(.vertical, 4)
                }
            }
        }
    }

    private func counts(_ g: MachineGroup) -> String {
        [g.urgent.count > 0 ? L("count.urgent", g.urgent.count) : nil,
         g.warning.count > 0 ? L("count.warning", g.warning.count) : nil].compactMap { $0 }.joined(separator: " · ")
    }

    private func foldLabel(_ list: String, _ n: Int) -> String {
        switch list {
        case "warning": t.foldedWarnings(n)
        case "info": t.foldedInfo(n)
        case "background": t.foldedBackground(n)
        default: t.foldedTestData(n)
        }
    }

    private func row(_ r: Row) -> some View {
        FindingRow(model: model, row: r, muted: isMuted(r), focus: $focus, move: move) { open(r) }
            .id(FocusTarget.item(r.id))
    }

    @ViewBuilder private func item(_ i: ListItem) -> some View {
        switch i {
        case .row(let r): row(r)
        case .group(let g):
            GroupRow(model: model, group: g, focus: $focus, move: move) { open(g) }
                .id(FocusTarget.item(g.id))
        }
    }

    private func fold<C: View>(_ id: String, _ label: String, @ViewBuilder _ content: @escaping () -> C) -> some View {
        let open = Binding(get: { openFolds.contains(id) },
                           set: { if $0 { openFolds.insert(id) } else { openFolds.remove(id) } })
        return Fold(id: id, label: label, text: t, open: open, focus: $focus, move: move, content: content)
            .id(FocusTarget.fold(id))
    }

    private func paged(_ id: String, _ items: [ListItem]) -> some View {
        Paged(id: id, rows: items, shown: Binding(get: { shown[id] ?? PanelFocus.pageSize }, set: { shown[id] = $0 }),
              focus: $focus, move: move) { item($0) }
    }

    // MARK: - Resolved and muted

    private var resolved: some View {
        fold(PanelFocus.resolved, t.resolvedSection(model.panel.resolved.count)) {
            ForEach(model.panel.resolved) { r in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    // The shield only for a verified fix.
                    Image(systemName: r.shield ? "checkmark.shield" : "minus.circle")
                        .accessibilityHidden(true)
                    TwoLines(title: t.title(r.finding), detail: t.resolution(r))
                }
                .accessibilityElement(children: .combine)
                .padding(.horizontal, 14).padding(.vertical, 4)
            }
        }
    }

    private var muted: some View {
        fold(PanelFocus.muted, t.mutedSection(model.panel.muted.count)) {
            paged(PanelFocus.muted, model.panel.muted.map { .row($0) })
        }
    }
}

/// A folded row ("2 warnings"): a click, Space or → opens it, ← closes
/// it. VoiceOver reads its state with it.
struct Fold<Content: View>: View {
    let id: String
    let label: String
    let text: PanelText
    @Binding var open: Bool
    var focus: FocusState<FocusTarget?>.Binding
    let move: (Int) -> Void
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .rotationEffect(.degrees(open ? 90 : 0))
                Text(label).font(.callout)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 14).padding(.vertical, 5)
            .contentShape(Rectangle())
            .onTapGesture { open.toggle() }
            .keyItem(FocusTarget.fold(id), focus: focus, activate: { open.toggle() },
                     fold: { open = $0 }, move: move)
            .accessibilityElement(children: .ignore)
            .accessibilityAddTraits(.isButton)
            .accessibilityLabel(text.fold(label, open: open))
            .accessibilityAction { open.toggle() }
            if open {
                VStack(alignment: .leading, spacing: 0) { content() }.padding(.leading, 12)
            }
        }
    }
}

struct TwoLines: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            // Two lines: a distribution's version leaves no room in one for
            // the advisory and its severity, at the end.
            Text(title).font(.callout).lineLimit(2).truncationMode(.middle).fixedSize(horizontal: false, vertical: true)
            if !detail.isEmpty { Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
        }
    }
}

/// A finding in the list: what and where. The whole row opens the detail,
/// where the command and "Mute…" are, so the list stays compact. It is one
/// element for VoiceOver, with "View detail" and "Copy command".
struct FindingRow: View {
    @ObservedObject var model: AppModel
    let row: Row
    /// Under "Muted": until when, in place of what to do.
    var muted = false
    /// The opened group it is in, which has said what its rows share.
    var group: FindingGroup?
    var focus: FocusState<FocusTarget?>.Binding
    let move: (Int) -> Void
    let open: () -> Void

    private var t: PanelText { model.text }
    private var copy: (() -> Void)? { row.copyText.map { c in { model.copy(c) } } }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            LevelGlyph(level: row.level)
            TwoLines(title: t.title(row), detail: muted ? t.decision(row) : group.map { t.detail(row, in: $0) } ?? t.detail(row))
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14).padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
        .keyItem(FocusTarget.item(row.id), focus: focus, activate: open, copy: copy, move: move)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(muted ? [t.title(row), t.decision(row)].joined(separator: ". ") : t.accessibilityLabel(row))
        .accessibilityHint(L("action.view_detail"))
        .accessibilityAction { open() }
        .accessibilityAction(named: Text(L("action.view_detail"))) { open() }
        .accessibilityAction(named: Text(L("action.copy_command"))) { copy?() }
    }
}

extension Color {
    /// The brand palette, light and dark.
    static let urgent = Color(nsColor: NSColor(name: nil) { a in
        a.bestMatch(from: [.darkAqua]) == .darkAqua ? NSColor(srgbRed: 1, green: 0.541, blue: 0.502, alpha: 1)
            : NSColor(srgbRed: 0.702, green: 0.071, blue: 0.235, alpha: 1)
    })
    static let warning = Color(nsColor: NSColor(name: nil) { a in
        a.bestMatch(from: [.darkAqua]) == .darkAqua ? NSColor(srgbRed: 0.949, green: 0.722, blue: 0.294, alpha: 1)
            : NSColor(srgbRed: 0.541, green: 0.353, blue: 0, alpha: 1)
    })
}

/// A command in monospace with the copy icon, which copies it whole.
struct CommandBlock: View {
    @ObservedObject var model: AppModel
    let command: String
    let lines: Int
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Text(command)
                .font(.system(.caption, design: .monospaced))
                .lineLimit(lines)
                .truncationMode(.tail)
                .textSelection(.enabled)
                // As tall as the button: a single line is centred with it.
                .frame(maxWidth: .infinity, minHeight: CopyButton.height, alignment: .leading)
            CopyButton(model: model, text: command)
        }
        .padding(6)
        .background(RoundedRectangle(cornerRadius: 5).fill(Color.secondary.opacity(0.1)))
        // With Increase contrast the block has an edge, not only a tint.
        .overlay(RoundedRectangle(cornerRadius: 5)
            .strokeBorder(Color.primary.opacity(contrast == .increased ? 0.6 : 0), lineWidth: 1))
    }
}

/// The command that cures a server's failed read, labelled as one for this
/// Mac, since a server's fixes run inside it.
struct ServerStep: View {
    @ObservedObject var model: AppModel
    let group: MachineGroup

    var body: some View {
        if let c = group.errorCommand {
            Text(L("command.run_here")).font(.caption.weight(.medium))
            CommandBlock(model: model, command: c, lines: 1)
        }
    }
}

/// "Back", at the top of a page: a click, Escape or ⌘[. All of it answers,
/// as far as its highlight shows: without a content shape a plain button
/// only takes the clicks that land on the letters or on the thin arrow.
struct BackButton: View {
    let back: () -> Void

    var body: some View {
        Button(action: back) {
            // As tall as the panel's bordered buttons.
            Label(L("action.back"), systemImage: "chevron.left")
                .padding(.horizontal, 8)
                .frame(height: height)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .hoverIcon()
        .keyboardShortcut(.cancelAction)
        .backShortcut(back)
        // The text stays in line with the page's margin, and the header
        // keeps its height whatever the control size.
        .padding(.horizontal, -8).padding(.vertical, -(height - BackButton.regular) / 2)
    }

    @Environment(\.controlSize) private var size

    /// As tall as a bordered button of the same control size.
    private var height: CGFloat { size == .large ? BackButton.large : BackButton.regular }
    static let regular: CGFloat = 20
    static let large: CGFloat = 28
}

/// The copy icon: copies `text` and shows a check for a moment. Its name,
/// for VoiceOver and the tooltip, says "Copy".
struct CopyButton: View {
    static let height: CGFloat = 20

    @ObservedObject var model: AppModel
    let text: String
    @State private var copied = false

    var body: some View {
        Button {
            model.copy(text)
            copied = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 12))
                .frame(width: 22, height: Self.height)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .hoverIcon()
        .foregroundStyle(copied ? Color.accentColor : .secondary)
        .help(copied ? L("action.copied") : L("action.copy"))
        .accessibilityLabel(copied ? L("action.copied") : L("action.copy"))
    }
}

/// A scroll view as tall as its content, up to `maxHeight`. In a menu bar
/// panel a ScrollView with only a maximum height collapses to nothing.
/// Its visible height goes to `viewport`, and rows inside can find where
/// they are in the coordinate space `FittedScroll.space`.
struct FittedScroll<Content: View>: View {
    static var space: String { "fitted-scroll" }

    let maxHeight: CGFloat
    var viewport: Binding<CGFloat>? = nil
    @ViewBuilder let content: () -> Content
    @State private var height: CGFloat = 0

    var body: some View {
        ScrollView {
            content().background(GeometryReader { g in
                Color.clear.preference(key: ContentHeight.self, value: g.size.height)
            })
        }
        .coordinateSpace(name: FittedScroll<EmptyView>.space)
        .frame(height: min(height, maxHeight))
        .onPreferenceChange(ContentHeight.self) { h in
            height = h
            viewport?.wrappedValue = min(h, maxHeight)
        }
    }
}

private struct ContentHeight: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

/// Where each urgent row starts, to count those below the visible part.
struct UrgentTops: PreferenceKey {
    static let defaultValue: [String: CGFloat] = [:]
    static func reduce(value: inout [String: CGFloat], nextValue: () -> [String: CGFloat]) {
        value.merge(nextValue()) { $1 }
    }
}

private struct PanelHeight: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

/// Fits the menu bar window to the panel's height, keeping its top edge
/// under the icon. SwiftUI grows that window when the content grows, but
/// leaves it tall when a fold closes.
struct WindowFitter: NSViewRepresentable {
    let height: CGFloat

    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ view: NSView, context: Context) {
        let target = height
        DispatchQueue.main.async {
            guard target > 0, let w = view.window else { return }
            var frame = w.frame
            let delta = target - w.contentRect(forFrameRect: frame).height
            guard abs(delta) > 0.5 else { return }
            frame.size.height += delta
            frame.origin.y -= delta
            w.setFrame(frame, display: true)
        }
    }
}

/// A folded list shown 50 rows at a time, with "Show 50 more" after them:
/// a fold of a thousand rows would build them all at once.
struct Paged<Item: Identifiable, Content: View>: View {
    let id: String
    let rows: [Item]
    @Binding var shown: Int
    var focus: FocusState<FocusTarget?>.Binding
    let move: (Int) -> Void
    @ViewBuilder let content: (Item) -> Content

    var body: some View {
        ForEach(rows.prefix(shown)) { content($0) }
        if rows.count > shown {
            let more = { shown += PanelFocus.pageSize }
            Text(L("panel.show_more", min(PanelFocus.pageSize, rows.count - shown)))
                .foregroundStyle(Color.accentColor)
                .padding(.horizontal, 14).padding(.vertical, 6)
                .contentShape(Rectangle())
                .onTapGesture(perform: more)
                .keyItem(FocusTarget.more(id), focus: focus, activate: more, move: move)
                .accessibilityAddTraits(.isButton)
                .accessibilityAction { more() }
                .id(FocusTarget.more(id))
        }
    }
}

/// Hover feedback for what is clickable but does not look like a button:
/// rows get a soft highlight, icons a round one, and both the pointing hand.
/// Native bordered buttons keep the system's look.
extension View {
    func hoverIcon() -> some View { modifier(Hover(shape: .icon)) }
    func pointingHand() -> some View { modifier(Hover(shape: nil)) }
}

struct Hover: ViewModifier {
    enum Shape { case row, icon }
    let shape: Shape?
    /// The keyboard is on it: it shows as under the pointer.
    var focused = false
    /// Off: only the focus shows.
    var pointer = true
    @State private var hovering = false
    @Environment(\.colorSchemeContrast) private var contrast

    func body(content: Content) -> some View {
        content
            .background(highlight)
            .onHover { h in
                guard pointer, h != hovering else { return }
                hovering = h
                if h { NSCursor.pointingHand.push() } else { NSCursor.pop() }
            }
            // A view that goes away under the pointer (a row that opens the
            // detail) never gets the hover's end: restore the cursor here.
            .onDisappear {
                if hovering { hovering = false; NSCursor.pop() }
            }
    }

    @ViewBuilder private var highlight: some View {
        let high = contrast == .increased
        let fill = Color.primary.opacity(hovering || focused ? (high ? 0.16 : 0.08) : 0)
        switch shape {
        case .row:
            // Focus also gets the system's accent outline: the highlight
            // alone is too faint to follow with the keyboard.
            RoundedRectangle(cornerRadius: 6).fill(fill)
                .overlay(RoundedRectangle(cornerRadius: 6)
                    .strokeBorder(Color.accentColor, lineWidth: focused ? (high ? 2 : 1.5) : 0))
                .padding(.horizontal, 6)
        case .icon: RoundedRectangle(cornerRadius: 5).fill(fill)
        case nil: EmptyView()
        }
    }
}

/// A button's label with a small spinner while it waits for the engine
/// ("Scanning…", "Checking…", muting).
struct BusyLabel: View {
    let title: String
    let busy: Bool
    /// With Reduce motion the text alone says it is working.
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 6) {
            if busy && !reduceMotion {
                ProgressView().controlSize(.small).scaleEffect(0.7).frame(width: 12, height: 12)
                    .accessibilityHidden(true)
            }
            Text(title)
        }
    }
}
