import AppKit
import HeedGuardKit
import SwiftUI

/// The first-run window. One screen per
/// step, with its buttons in a footer and one primary at most; no Back, no
/// Skip on the welcome. Settings shows it again.
struct FirstRunView: View {
    @ObservedObject var setup: Setup
    @ObservedObject var model: AppModel

    init(setup: Setup) {
        self.setup = setup
        model = setup.model
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group {
                switch setup.step {
                case .welcome: welcome
                case .folders: folders
                case .notifications: notifications
                case .scanning: scanning
                }
            }
            .padding(.horizontal, 28)
            // Under the title bar: as far from its buttons as the footer's
            // buttons are from their separator.
            .padding(.top, 4)
            .padding(.bottom, 24)
            Divider()
            HStack(spacing: 8) {
                Spacer()
                buttons
            }
            // Large, like the panel's: one or two buttons per step.
            .controlSize(.large)
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .frame(width: 520, alignment: .topLeading)
        .fixedSize(horizontal: false, vertical: true)
        .background(Color(nsColor: .textBackgroundColor))
    }

    @ViewBuilder private var buttons: some View {
        switch setup.step {
        case .welcome:
            Button(L("firstrun.continue")) { setup.registerAgent() }.keyboardShortcut(.defaultAction)
        case .folders:
            Button(L("firstrun.continue")) { setup.allowFolders() }
                .keyboardShortcut(.defaultAction).disabled(setup.busy)
        case .notifications:
            // "Not now" weighs the same as accepting: two equal buttons,
            // neither primary.
            Button(L("firstrun.notif_later")) { setup.startScan() }
            Button(L("firstrun.notif_allow")) { setup.requestNotifications() }
        case .scanning:
            Button(L("firstrun.close")) { setup.close() }.keyboardShortcut(.defaultAction)
        }
    }

    // MARK: - C1 Welcome

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 16) {
            // The icon's image has a margin of its own around the tile.
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 80, height: 80)
                .padding(-8).accessibilityHidden(true)
            title(L("firstrun.welcome_title"))
            VStack(alignment: .leading, spacing: 0) {
                Divider()
                ForEach([L("firstrun.welcome_reads"), L("firstrun.welcome_local"), L("firstrun.welcome_activity")], id: \.self) { s in
                    Text(s).fixedSize(horizontal: false, vertical: true).padding(.vertical, 9)
                    Divider()
                }
            }
            notes(L("firstrun.not_title"), [L("firstrun.not_fixes"), L("firstrun.not_root"), L("firstrun.not_everything")])
            Box { BoxRow(symbol: "clock", text: L("firstrun.agent_line")) }
        }
    }

    // MARK: - C2.1 Home folder and its permissions

    private var folders: some View {
        VStack(alignment: .leading, spacing: 16) {
            heading(1, L("firstrun.home_title"), L("firstrun.home_text"))
            if let note = setup.agentNote { agentLine(note) }
            Box {
                BoxRow(symbol: "folder", text: L("firstrun.home_protected"), strong: true)
                Divider()
                BoxRow(symbol: "exclamationmark.triangle", text: L("firstrun.home_denied"))
                Divider()
                BoxRow(symbol: "icloud", text: L("firstrun.home_icloud"))
                Divider()
                BoxRow(symbol: "gearshape", text: L("firstrun.home_later"))
            }
            Box {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "clock.arrow.circlepath").foregroundStyle(.secondary).frame(width: 20).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(L("history.use")).font(.callout.weight(.semibold))
                        Text(L("history.text")).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    .accessibilityElement(children: .combine)
                    Spacer(minLength: 8)
                    Toggle(L("history.use"), isOn: $setup.useHistory).labelsHidden().toggleStyle(.switch).controlSize(.small)
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
            }
            notes(L("firstrun.also_title"), [L("firstrun.also_brew"), L("firstrun.also_apps"), L("firstrun.also_agents")])
        }
    }

    // MARK: - C2.2 Notifications

    private var notifications: some View {
        heading(2, L("firstrun.notif_title"), L("firstrun.notif_text"))
    }

    // MARK: - C4 and C5 First scan

    private var scanning: some View {
        VStack(alignment: .leading, spacing: 16) {
            switch setup.scanState {
            case .waiting, .running:
                title(setup.again ? L("firstrun.rescan_title") : L("firstrun.scan_title"))
                Box {
                    part(.advisories, L("firstrun.part_advisories"))
                    Divider()
                    part(.packages, L("firstrun.part_packages"))
                    Divider()
                    part(.match, L("firstrun.part_match"))
                }
                Text(L("firstrun.scan_close")).font(.callout).foregroundStyle(.secondary)
            case .done:
                title(setup.again ? L("firstrun.redone_title") : L("firstrun.done_title"))
                result(model.verdict, detail: model.text.summary(model.panel, now: model.now))
            case .failed(let why):
                title(setup.again ? L("firstrun.refailed_title") : L("firstrun.failed_title"))
                result(why)
            }
            if let note = setup.agentNote { agentLine(note) }
        }
    }

    /// One part of the scan with its state in words, how far it is while it
    /// runs, and a check once done. Always one line, so that no row changes
    /// its height; no bar and no percentage, which nothing measures.
    private func part(_ p: FirstScan.Part, _ name: String) -> some View {
        let state = setup.scan.state(p)
        let word = state == .done ? L("firstrun.part_done") : state == .running ? L("firstrun.part_running") : L("firstrun.part_pending")
        let detail = state == .running ? setup.progress.flatMap { model.text.progressDetail($0) } : nil
        return HStack(spacing: 10) {
            Image(systemName: state == .done ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(state == .done ? Color.accentColor : .secondary)
                .frame(width: 20, height: 20).accessibilityHidden(true)
            Text(name).foregroundStyle(state == .pending ? .secondary : .primary)
            Spacer()
            Text([detail, word].compactMap { $0 }.joined(separator: " · "))
                .font(.callout).foregroundStyle(.secondary).monospacedDigit()
        }
        .lineLimit(1)
        .padding(.horizontal, 14).padding(.vertical, 9)
        .accessibilityElement(children: .combine)
    }

    /// What the scan found, next to the icon to look for in the menu bar.
    private func result(_ line: String, detail: String? = nil) -> some View {
        Box {
            HStack(alignment: .top, spacing: 12) {
                Image(nsImage: MenuBarIcon.image(model.panel.icon)).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(line).fontWeight(.semibold).fixedSize(horizontal: false, vertical: true)
                    if let detail {
                        Text(detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Text(L("firstrun.done_text")).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
        }
    }

    // MARK: - Parts

    private func title(_ s: String) -> some View {
        Text(s).font(.title2.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
    }

    private func heading(_ step: Int, _ name: String, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L("firstrun.step", step, 2)).font(.callout).foregroundStyle(.secondary)
            title(name)
            Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.top, 2)
        }
    }

    /// A short list under a small heading, quieter than the rest.
    private func notes(_ heading: String, _ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(heading).fontWeight(.semibold)
            ForEach(lines, id: \.self) { s in Text(s).fixedSize(horizontal: false, vertical: true) }
        }
        .font(.callout).foregroundStyle(.secondary)
    }

    /// The agent could not be registered or needs approval: said once, with
    /// the way to fix it, without blocking the rest.
    private func agentLine(_ note: String) -> some View {
        Box {
            VStack(alignment: .leading, spacing: 0) {
                BoxRow(symbol: "info.circle", text: note)
                if setup.agentNeedsApproval {
                    Button(L("firstrun.open_login_items")) { setup.openLoginItems() }
                        .padding(.leading, 44).padding(.bottom, 12)
                }
            }
        }
    }
}

/// A box with a hairline border; its rows bring their own margins, so that
/// the separators between them reach the edges.
private struct Box<Content: View>: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.primary.opacity(0.04)))
            .overlay(RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.primary.opacity(contrast == .increased ? 0.6 : 0.12), lineWidth: 1))
    }
}

private struct BoxRow: View {
    let symbol: String
    let text: String
    var strong = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(.secondary).frame(width: 20).accessibilityHidden(true)
            Text(text).font(.callout).fontWeight(strong ? .semibold : .regular).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }
}
