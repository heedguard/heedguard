import HeedGuardKit
import SwiftUI

/// What the header needs besides the panel: which row is busy, how far it
/// is, and whether the buttons can run something.
struct HeaderRun {
    var part: RunPart?
    var progress: EngineProgress?
    var enabled = true
}

/// The verdict and, always on a line of their own, the counts: the header
/// is as high with one of them as with all.
struct Headline: View {
    let panel: Panel
    let text: PanelText

    var body: some View {
        let line = text.headline(panel)
        VStack(alignment: .leading, spacing: 2) {
            Text(line.verdict).font(.headline).lineLimit(1)
            if !line.counts.isEmpty {
                Text(line.counts).font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).minimumScaleFactor(0.75).frame(height: 16).help(line.counts)
            }
        }
    }
}

/// The rows under the verdict: when the last scan and
/// the last update of the advisories were, each with its button. While one
/// runs, its row says which part it is at. Every row is one line high, so
/// nothing below moves from one phase to the next.
struct StatusRows: View {
    let panel: Panel
    let text: PanelText
    let now: Date
    let run: HeaderRun
    let scan: () -> Void
    let update: () -> Void

    var body: some View {
        let scanned = text.scanLine(panel, now: now)
        let database = text.advisoriesLine(panel, now: now)
        VStack(alignment: .leading, spacing: 1) {
            StatusRow(symbol: "laptopcomputer", line: scanned, busy: busy(.scan), enabled: run.enabled,
                      action: L("action.scan_now"), short: L("action.scan_now"), keys: "⌘R", modifiers: .command, primary: scanned.stale, run: scan)
            StatusRow(symbol: "cylinder.split.1x2", line: database, busy: busy(.advisories), enabled: run.enabled,
                      action: L("action.update_database"), short: L("action.update_short"), keys: "⇧⌘R", modifiers: [.command, .shift],
                      primary: database.stale && !scanned.stale, run: update)
        }
    }

    private func busy(_ part: RunPart) -> String? {
        run.part == part ? text.busyLine(part, run.progress) : nil
    }
}

private struct StatusRow: View {
    let symbol: String
    let line: StatusLine
    /// What to say instead while it runs.
    let busy: String?
    let enabled: Bool
    /// The button's name, and its words when the row is out of date.
    let action: String
    let short: String
    /// The shortcut, on R, as text and as its modifiers.
    let keys: String
    let modifiers: EventModifiers
    /// One primary button at most.
    let primary: Bool
    let run: () -> Void
    /// With Reduce motion the text alone says it is working.
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol).frame(width: 18).foregroundStyle(.secondary).accessibilityHidden(true)
            Text(busy ?? line.text)
                .fontWeight(line.stale && busy == nil ? .semibold : .regular)
                .foregroundStyle(line.stale && busy == nil ? .primary : .secondary)
                .monospacedDigit()
                .lineLimit(1).truncationMode(.middle).minimumScaleFactor(0.8)
                .help(busy == nil ? line.exact ?? "" : "")
            Spacer(minLength: 4)
            button
        }
        .font(.callout)
        .frame(height: 20)
    }

    @ViewBuilder private var button: some View {
        if busy != nil {
            // The shortcut's button goes away with it: one run at a time.
            if reduceMotion {
                Image(systemName: "ellipsis").frame(width: 24, height: 20).foregroundStyle(.secondary).accessibilityHidden(true)
            } else {
                ProgressView().controlSize(.small).scaleEffect(0.8).frame(width: 24, height: 20).accessibilityHidden(true)
            }
        } else if line.stale {
            let b = Button(short, action: run).keyboardShortcut("r", modifiers: modifiers).controlSize(.small).disabled(!enabled)
                .accessibilityLabel(action).help(L("action.with_keys", action, keys))
            if primary { b.buttonStyle(.borderedProminent) } else { b.buttonStyle(.bordered) }
        } else {
            Button(action: run) {
                Image(systemName: "arrow.clockwise").frame(width: 24, height: 20).contentShape(Rectangle())
            }
            .keyboardShortcut("r", modifiers: modifiers)
            .buttonStyle(.borderless)
            .modifier(Hover(shape: .icon, pointer: enabled))
            .disabled(!enabled)
            .accessibilityLabel(action).help(L("action.with_keys", action, keys))
        }
    }
}

/// A card for what is not a finding, at the end of the header or in a detail:
/// a tint and a symbol of its own, never a level's.
struct HeaderCard<Content: View>: View {
    let symbol: String
    let tint: Color
    /// How high the first line is, to level the symbol with it.
    var line: CGFloat = 16
    /// From the edge around it to the card, and from there to its content: in
    /// the header, it lines up with the rows above.
    var outset: CGFloat = 5
    @ViewBuilder let content: Content
    @Environment(\.colorSchemeContrast) private var contrast
    private let inset: CGFloat = 9

    var body: some View {
        // The symbol is level with the title, however high the card is.
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: symbol).font(.title3).frame(width: 18, height: line).foregroundStyle(tint).accessibilityHidden(true)
            HStack(spacing: 8) { content }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, inset).padding(.vertical, line > 16 ? 4 : 6)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(tint.opacity(0.12)))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
            .strokeBorder(tint.opacity(contrast == .increased ? 1 : 0.3), lineWidth: contrast == .increased ? 1 : 0.5))
        .padding(.horizontal, outset)
    }
}

/// A newer HeedGuard: in the system's accent colour and with an arrow, since
/// nothing is wrong with the installed one. One line with an icon button, like
/// the rows above it; only what went wrong adds lines under it.
struct NewReleaseCard: View {
    @ObservedObject var model: AppModel
    let release: NewRelease
    /// With Reduce motion the text alone says it is working.
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let line = model.text.upgrade(release, model.upgrade)
        let running = model.upgrade == .running
        HeaderCard(symbol: "arrow.up.circle.fill", tint: .accentColor, line: 20) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 4) {
                    Text(line.title).font(.callout.weight(.semibold)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.8)
                        .help(running ? line.detail ?? "" : release.command ?? "")
                    Spacer(minLength: 4)
                    if running { progress } else { buttons(failed: line.detail != nil) }
                }
                .frame(height: 20)
                if !running, let why = line.detail {
                    Text(verbatim: why).font(.caption).foregroundStyle(.secondary).lineLimit(5)
                        .fixedSize(horizontal: false, vertical: true).padding(.bottom, 2)
                }
            }
        }
        .contextMenu {
            if let c = release.command { Button(L("action.copy_command")) { model.copy(c) } }
        }
    }

    @ViewBuilder private var progress: some View {
        if reduceMotion {
            Image(systemName: "ellipsis").frame(width: 24, height: 20).foregroundStyle(.secondary).accessibilityHidden(true)
        } else {
            ProgressView().controlSize(.small).scaleEffect(0.8).frame(width: 24, height: 20).accessibilityHidden(true)
        }
    }

    /// "Update"; the command to copy beside it only when that failed or when
    /// the app cannot do it. Updating waits for a scan to end: Homebrew
    /// would stop it halfway.
    @ViewBuilder private func buttons(failed: Bool) -> some View {
        let can = model.canUpgrade(release)
        if SelfUpgrade.offered(model.upgrade, release) {
            if failed || !can, let c = release.command { CopyButton(model: model, text: c) }
            if can {
                let name = failed ? L("release.upgrade_again") : L("release.upgrade")
                Button { model.upgradeSelf(release) } label: {
                    Image(systemName: failed ? "arrow.clockwise" : "square.and.arrow.down")
                        .frame(width: 24, height: 20).contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .modifier(Hover(shape: .icon, pointer: model.scanning == .idle))
                .disabled(model.scanning != .idle)
                .accessibilityLabel(name).help(name)
            }
        }
    }
}

/// What macOS keeps HeedGuard from doing, with the way to its settings. In
/// the system's orange, as something is missing: brighter than a warning's
/// amber and away from an urgent's crimson.
struct PermissionCard: View {
    @ObservedObject var model: AppModel
    @ObservedObject var setup: Setup

    var body: some View {
        if let note = setup.note(model.document) {
            let line = model.text.permission(note)
            HeaderCard(symbol: note.symbol, tint: .orange) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(line.title).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                    Text(line.detail).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Button(line.open) { setup.openSettings(note) }
                        if !note.ids.isEmpty {
                            Button(L("permission.silence")) { setup.silence(note) }
                        }
                    }
                    .controlSize(.small).padding(.top, 4)
                }
            }
        }
    }
}

/// Says once, on a Mac set up before HeedGuard read it, that it looks in the
/// shell's history, with the way to turn it off.
struct ShellHistoryCard: View {
    @ObservedObject var model: AppModel
    @ObservedObject var setup: Setup

    var body: some View {
        if setup.historyNote {
            HeaderCard(symbol: "clock.arrow.circlepath", tint: .accentColor) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L("history.heading")).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                    Text(L("history.text")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Button(L("history.keep")) { setup.answerShellHistory(keep: true) }
                        Button(L("history.turn_off")) { setup.answerShellHistory(keep: false) }
                    }
                    .controlSize(.small).padding(.top, 4)
                }
            }
        }
    }
}
