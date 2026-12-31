import HeedGuardKit
import SwiftUI

/// A group in a list: what and how many, with the worst level. It opens the
/// group, where its one command is, if it has one.
struct GroupRow: View {
    @ObservedObject var model: AppModel
    let group: FindingGroup
    var focus: FocusState<FocusTarget?>.Binding
    let move: (Int) -> Void
    let open: () -> Void

    private var t: PanelText { model.text }
    private var copy: (() -> Void)? { group.command.map { c in { model.copy(c) } } }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            LevelGlyph(level: group.level)
            TwoLines(title: t.title(group), detail: t.detail(group))
            Spacer(minLength: 0)
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 14).padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
        .keyItem(FocusTarget.item(group.id), focus: focus, activate: open, copy: copy, move: move)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(t.accessibilityLabel(group))
        .accessibilityHint(L("action.view_detail"))
        .accessibilityAction { open() }
        .accessibilityAction(named: Text(L("action.view_detail"))) { open() }
        .accessibilityAction(named: Text(L("action.copy_command"))) { copy?() }
    }
}

/// A group, in place of the list: the command that fixes all its findings, or
/// what they share, then each one, which opens its own detail.
struct GroupView: View {
    @ObservedObject var model: AppModel
    let group: FindingGroup
    @Binding var page: PanelView.Page
    /// The row a detail was opened from, to give it the focus back.
    let initialFocus: String?
    let open: (Row) -> Void
    @FocusState private var focus: FocusTarget?

    private var t: PanelText { model.text }

    private var order: [FocusTarget] { (group.fixed + group.left).map { .item($0.id) } }

    private func rows(_ rs: [Row]) -> some View {
        ForEach(rs) { r in
            FindingRow(model: model, row: r, group: group, focus: $focus,
                       move: { focus = PanelFocus.step(order, from: focus, by: $0) }) { open(r) }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                BackButton { page = .list }
                Spacer()
                LevelGlyph(level: group.level)
                Text(t.level(group.level)).font(.caption.weight(.semibold))
            }
            .padding(12)
            Divider()
            FittedScroll(maxHeight: 520) {
                VStack(alignment: .leading, spacing: 0) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(t.title(group)).font(.headline).fixedSize(horizontal: false, vertical: true)
                        Text(t.paths(group)).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                        if let c = group.command {
                            Text(t.fixes(group)).font(.caption.weight(.semibold))
                            if let label = t.commandLabel(machine: group.machine) { Text(label).font(.caption.weight(.medium)) }
                            CommandBlock(model: model, command: c, lines: 6)
                            ForEach(t.notes(group), id: \.self) { CommandNote(text: $0) }
                        }
                        if let s = t.summary(group) {
                            Text(s).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                        if let r = group.removal {
                            RemovalSection(model: model, removals: [r])
                            Divider().padding(.vertical, 4)
                        }
                        Text(L("group.list")).font(.caption.weight(.semibold))
                    }
                    .padding([.horizontal, .top], 14)
                    // The rows bring their own margin above.
                    .padding(.bottom, 4)
                    VStack(alignment: .leading, spacing: 0) {
                        rows(group.fixed)
                        if !group.left.isEmpty {
                            if group.command != nil {
                                Text(L("group.left")).font(.caption.weight(.semibold))
                                    .padding(.horizontal, 14).padding(.top, 8).padding(.bottom, 4)
                            }
                            rows(group.left)
                        }
                    }
                    .padding(.bottom, 8)
                }
            }
            Divider()
            HStack {
                Button { model.check(group) } label: {
                    BusyLabel(title: model.scanning == .idle || model.scanning == .writing ? L("action.check_again") : L("action.checking"), busy: model.scanning == .ours || model.scanning == .other)
                }
                    .disabled(model.scanning != .idle || model.engine == nil)
                    .keyboardShortcut("r")
                Spacer()
                ClaudeMenu(model: model, subject: { .group(ClaudeGroup(group)) }, copyOnly: ClaudeGroup(group).copyOnly) {
                    page = .claudeGroup(group)
                }
            }
            .padding(10)
        }
        .onAppear {
            let f = FocusTarget.item(initialFocus ?? (group.fixed + group.left).first?.id ?? "")
            DispatchQueue.main.async { focus = f }
        }
    }
}
