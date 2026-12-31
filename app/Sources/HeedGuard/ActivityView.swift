import AppKit
import HeedGuardKit
import SwiftUI

/// The app's own windows, "Activity" and "Settings". The app has no
/// Dock icon, so each comes to the front itself when opened.
@MainActor
final class Windows {
    private let model: AppModel
    private var activity: NSWindow?
    private var settings: NSWindow?

    init(model: AppModel) { self.model = model }

    func showActivity() {
        if activity == nil {
            activity = make(L("activity.title"), size: NSSize(width: 720, height: 560), ActivityView(model: model))
        }
        show(activity)
    }

    func showSettings(_ section: SettingsView.Section? = nil) {
        if let section { model.settingsSection = section }
        if settings == nil {
            settings = make(L("settings.title"), size: NSSize(width: 640, height: 440), SettingsView(model: model))
        }
        show(settings)
    }

    /// macOS's own About panel: icon, name, build and copyright come from
    /// Info.plist, and so does the version, with its beta suffix. The link opens the licenses of what the engine
    /// includes, which tools/bundle.sh writes; outside a bundle there is none.
    func showAbout() {
        var options: [NSApplication.AboutPanelOptionKey: Any] = [:]
        if let v = AppVersion.full(Bundle.main.infoDictionary) { options[.applicationVersion] = v }
        if let licenses = Bundle.main.url(forResource: "ThirdPartyLicenses", withExtension: "txt") {
            let centred = NSMutableParagraphStyle()
            centred.alignment = .center
            options[.credits] = NSAttributedString(string: L("about.licenses"), attributes: [
                .link: licenses, .paragraphStyle: centred,
                .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize),
            ])
        }
        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(options: options)
    }

    private func make<V: View>(_ title: String, size: NSSize, _ view: V) -> NSWindow {
        let w = NSWindow(contentRect: NSRect(origin: .zero, size: size),
                         styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        w.title = title
        w.isReleasedWhenClosed = false
        w.contentView = NSHostingView(rootView: view)
        w.setFrameAutosaveName(title)
        if !w.setFrameUsingName(title) { w.center() }
        return w
    }

    private func show(_ w: NSWindow?) {
        NSApp.activate(ignoringOtherApps: true)
        w?.makeKeyAndOrderFront(nil)
    }
}

/// The window "Activity": one line per run,
/// newest first, which opens to its sections. "Scan now" and ⌘R are in its
/// bar.
struct ActivityView: View {
    @ObservedObject var model: AppModel
    @State private var log = ActivityLog.empty
    @State private var filter = ActivityFilter.all
    @State private var open: Set<String> = []
    @State private var loading = true

    private var t: PanelText { model.text }
    private var runs: [ActivityRun] { log.runs.filter(filter.keeps) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(L("activity.title")).font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                    Text(L("activity.retention", ActivityLog.days)).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button { model.scan() } label: {
                    BusyLabel(title: model.scanning == .idle || model.scanning == .writing ? L("action.scan_now") : model.busyTitle, busy: model.scanning == .ours || model.scanning == .other)
                }
                .disabled(model.scanning != .idle || model.engine == nil)
                .keyboardShortcut("r")
            }
            .padding(16)
            Picker(L("activity.filter"), selection: $filter) {
                ForEach(ActivityFilter.allCases, id: \.self) { f in Text(t.filter(f)).tag(f) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .padding(.horizontal, 16).padding(.bottom, 10)
            Divider()
            if runs.isEmpty {
                Text(loading ? L("activity.loading") : L("activity.empty"))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(runs) { r in
                            RunRow(model: model, run: r, open: binding(r.id))
                            // The footer has its own line under the last one.
                            if r.id != runs.last?.id { Divider() }
                        }
                    }
                }
            }
            Divider()
            HStack(spacing: 8) {
                if log.skipped > 0 {
                    Text(L("activity.skipped", log.skipped)).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Text(L("activity.terminal")).font(.caption).foregroundStyle(.secondary)
                CommandBlock(model: model, command: model.terminalName + " log", lines: 1).fixedSize()
            }
            .padding(10)
        }
        .frame(minWidth: 560, minHeight: 360)
        .onAppear(perform: reload)
        .onChange(of: model.document?.generatedAt) { _ in reload() }
        .onChange(of: model.scanning) { _ in reload() }
    }

    private func binding(_ id: String) -> Binding<Bool> {
        Binding(get: { open.contains(id) }, set: { if $0 { open.insert(id) } else { open.remove(id) } })
    }

    /// Ninety days of log can be megabytes: read off the main thread.
    private func reload() {
        let paths = model.paths
        let since = Calendar.current.date(byAdding: .day, value: -ActivityLog.days, to: Date()) ?? Date()
        Task.detached(priority: .userInitiated) {
            let l = ActivityLog.read(paths, since: since)
            await MainActor.run {
                log = l
                loading = false
            }
        }
    }
}

/// A run: when, what it found and what ran, on one line; opened, its
/// sections and "Copy entry".
private struct RunRow: View {
    @ObservedObject var model: AppModel
    let run: ActivityRun
    @Binding var open: Bool

    private var t: PanelText { model.text }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .rotationEffect(.degrees(open ? 90 : 0))
                Text(t.when(run)).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                    .frame(width: 130, alignment: .leading)
                Text(t.summary(run)).font(.callout).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                Text(t.kind(run)).font(.caption).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 16).padding(.vertical, 8)
            .contentShape(Rectangle())
            .onTapGesture { open.toggle() }
            .accessibilityElement(children: .ignore)
            .accessibilityAddTraits(.isButton)
            .accessibilityLabel([t.when(run), t.summary(run), t.kind(run)].joined(separator: ". "))
            .accessibilityValue(open ? L("panel.expanded") : L("panel.collapsed"))
            .accessibilityAction { open.toggle() }
            .pointingHand()
            if open {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(t.sections(run), id: \.title) { s in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(s.title).font(.caption.weight(.semibold)).accessibilityAddTraits(.isHeader)
                            ForEach(Array(s.lines.enumerated()), id: \.offset) { _, line in
                                Text(line).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    Button(L("activity.copy_entry")) { model.copy(t.plainText(run)) }
                }
                .padding(.leading, 46).padding(.trailing, 16).padding(.bottom, 12)
            }
        }
    }
}
