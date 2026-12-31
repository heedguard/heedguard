import AppKit
import HeedGuardKit
import SwiftUI
import UserNotifications

/// The window "Settings". Every change goes
/// through `heedguard config`, which checks it and logs it; there is no
/// "Save" button: a change applies at once, as in System Settings.
struct SettingsView: View {
    @ObservedObject var model: AppModel
    @State private var config = EngineConfig.defaults
    /// What the engine said when it refused the last change.
    @State private var problem: String?
    @State private var busy = false
    @State private var notificationsDenied = false
    @State private var engineVersion: String?
    @State private var addingServer = false

    enum Section: String, CaseIterable, Identifiable {
        case folders, servers, frequency, claude, general
        var id: String { rawValue }
        var icon: String {
            switch self {
            case .folders: "folder"
            case .servers: "server.rack"
            case .frequency: "clock"
            case .claude: "sparkles"
            case .general: "gearshape"
            }
        }
    }

    private var t: PanelText { model.text }
    private var section: Section { model.settingsSection }

    var body: some View {
        HStack(spacing: 0) {
            List(Section.allCases, selection: $model.settingsSection) { s in
                Label(L("settings.section.\(s.rawValue)"), systemImage: s.icon).tag(s)
            }
            .listStyle(.sidebar)
            .frame(width: 170)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text(L("settings.section.\(section.rawValue)")).font(.title2.weight(.semibold))
                        .accessibilityAddTraits(.isHeader)
                    switch section {
                    case .folders: folders
                    case .servers: servers
                    case .frequency: frequency
                    case .claude: claude
                    case .general: general
                    }
                    if let p = problem {
                        Text(p).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .frame(minWidth: 560, minHeight: 380)
        .onAppear(perform: reload)
        .onChange(of: model.settingsSection) { _ in problem = nil }
    }

    // MARK: - Folders

    private var folders: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("settings.home_text")).fixedSize(horizontal: false, vertical: true)
            Text(L("settings.excluded")).font(.headline)
            list(config.excludedFolders, empty: L("settings.excluded_none")) { path in
                Button(L("settings.include_again")) {
                    guard let engine = model.engine else { return }
                    change {
                        do {
                            let r = await Runner.run(try engine.removeExcluded(path))
                            return r.ok ? nil : L("settings.refused", r.message)
                        } catch {
                            return L("settings.refused", String(describing: error))
                        }
                    }
                }
                .disabled(busy || model.engine == nil)
            }
            Button(L("settings.exclude_folder")) { excludeFolder() }.disabled(busy || model.engine == nil)
            Text(L("settings.excluded_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            Text(L("settings.extra")).font(.headline).padding(.top, 6)
            list(config.watchedFolders.map(\.path), empty: L("settings.extra_none")) { path in
                Button(L("settings.remove")) { removeFolder(path) }
                    .disabled(busy || model.engine == nil)
            }
            Button(L("settings.add_folder")) { addFolders() }.disabled(busy || model.engine == nil)
            Text(L("settings.folders_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            Text(L("history.heading")).font(.headline).padding(.top, 6)
            Toggle(L("history.use"), isOn: Binding(get: { model.shellHistory ?? true }, set: { v in
                change { await model.useShellHistory(v) }
            }))
            .disabled(busy || model.engine == nil)
            Text(L("history.text")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    /// A bordered list of folders, each with its button.
    private func list<B: View>(_ paths: [String], empty: String, @ViewBuilder button: @escaping (String) -> B) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if paths.isEmpty {
                Text(empty).foregroundStyle(.secondary).padding(10)
            }
            ForEach(paths, id: \.self) { path in
                HStack(alignment: .firstTextBaseline) {
                    Text(tildePath(path)).font(.body.monospaced()).textSelection(.enabled)
                    Spacer()
                    button(path)
                }
                .padding(10)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.secondary.opacity(0.3)))
    }

    private func pick(_ prompt: String, directory: URL? = nil, multiple: Bool) -> [URL] {
        let p = NSOpenPanel()
        p.canChooseFiles = false
        p.canChooseDirectories = true
        p.allowsMultipleSelection = multiple
        p.canCreateDirectories = false
        p.prompt = prompt
        p.directoryURL = directory
        NSApp.activate(ignoringOtherApps: true)
        return p.runModal() == .OK ? p.urls : []
    }

    /// Asks before HeedGuard reads less, which a hostile process would want.
    /// The engine then takes it without asking again, as its parent is the
    /// signed app. Cancel is the default button.
    private func confirm(_ title: String, _ text: String, _ action: String) -> Bool {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.addButton(withTitle: L("action.cancel"))
        a.addButton(withTitle: action)
        NSApp.activate(ignoringOtherApps: true)
        return a.runModal() == .alertSecondButtonReturn
    }

    private func removeFolder(_ path: String) {
        guard let engine = model.engine,
              confirm(L("settings.remove_confirm_title", tildePath(path)), L("settings.remove_confirm_text"), L("settings.remove_confirm"))
        else { return }
        change {
            do {
                let r = await Runner.run(try engine.removeFolder(path))
                return r.ok ? nil : L("settings.refused", r.message)
            } catch {
                return L("settings.refused", String(describing: error))
            }
        }
    }

    /// Excluding hides repos, so it asks first.
    private func excludeFolder() {
        guard let engine = model.engine,
              let url = pick(L("settings.exclude_prompt"), directory: FileManager.default.homeDirectoryForCurrentUser, multiple: false).first,
              confirm(L("settings.exclude_confirm_title", tildePath(url.path)), L("settings.exclude_confirm_text"), L("settings.exclude"))
        else { return }
        change {
            do {
                let r = await Runner.run(try engine.addExcluded(url.path))
                return r.ok ? nil : L("settings.refused", r.message)
            } catch {
                return L("settings.refused", String(describing: error))
            }
        }
    }

    private func addFolders() {
        guard let engine = model.engine else { return }
        let urls = pick(L("firstrun.folders_choose_prompt"), multiple: true)
        guard !urls.isEmpty else { return }
        change {
            var errors: [String] = []
            for url in urls {
                do {
                    let r = await Runner.run(try engine.addFolder(url.path))
                    if !r.ok { errors.append(L("firstrun.folder_refused", tildePath(url.path), r.message)) }
                } catch {
                    errors.append(L("firstrun.folder_refused", tildePath(url.path), String(describing: error)))
                }
            }
            return errors.isEmpty ? nil : errors.joined(separator: "\n")
        }
    }

    // MARK: - Servers

    private var servers: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("settings.servers_text")).fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 0) {
                if config.servers.isEmpty {
                    Text(L("settings.servers_none")).foregroundStyle(.secondary).padding(10)
                }
                ForEach(config.servers, id: \.alias) { server($0).padding(10) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 6).strokeBorder(Color.secondary.opacity(0.3)))
            HStack {
                Button(L("settings.add_server")) { addingServer = true }.disabled(busy || model.engine == nil)
                if !config.servers.isEmpty {
                    let idle = model.scanning == .idle || model.scanning == .writing
                    Button(idle ? L("action.scan_now") : model.busyTitle) { model.scan() }
                        .disabled(!idle || busy || model.engine == nil)
                }
            }
            if let p = model.problem {
                Text(p).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Text(L("settings.servers_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .sheet(isPresented: $addingServer) {
            AddServerView(model: model, added: config.servers.map(\.alias)) { alias, allow in
                await addServer(alias, allowPrompts: allow)
            }
        }
    }

    private func server(_ s: EngineConfig.Server) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 3) {
                Text(s.alias).font(.body.monospaced()).textSelection(.enabled)
                Text(t.serverLine(s.alias, in: model.panel, now: model.now))
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let g = model.panel.machines.first(where: { $0.id == s.alias && !$0.isLocal }) {
                    ServerStep(model: model, group: g)
                }
                if s.allowPrompts == true {
                    Text(L("settings.server_allows_prompts")).font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            Button(L("settings.remove")) { removeServer(s.alias) }
                .disabled(busy || model.engine == nil)
                .accessibilityLabel(L("settings.remove_server_access", s.alias))
        }
    }

    /// Returns what the engine said when it refused; nil when it is added.
    private func addServer(_ alias: String, allowPrompts: Bool) async -> String? {
        guard let engine = model.engine else { return L("panel.no_engine") }
        do {
            let r = await Runner.run(try engine.addServer(alias, allowPrompts: allowPrompts))
            reload()
            return r.ok ? nil : L("settings.refused", r.message)
        } catch {
            return L("settings.server_bad_alias")
        }
    }

    private func removeServer(_ alias: String) {
        guard let engine = model.engine,
              confirm(L("settings.remove_confirm_title", alias), L("settings.remove_server_text"), L("settings.remove_confirm"))
        else { return }
        change {
            do {
                let r = await Runner.run(try engine.removeServer(alias))
                return r.ok ? nil : L("settings.refused", r.message)
            } catch {
                return L("settings.refused", String(describing: error))
            }
        }
    }

    // MARK: - Frequency

    private var frequency: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("settings.frequency_text")).fixedSize(horizontal: false, vertical: true)
            Text(L("settings.advisories")).font(.headline)
            picker(L("settings.on_power"), .advisoriesOnPower, Frequency.advisoriesOnPower, config.schedule.advisoriesOnPower)
            picker(L("settings.on_battery"), .advisoriesOnBattery, Frequency.advisoriesOnBattery, config.schedule.advisoriesOnBattery)
            Text(L("settings.inventory")).font(.headline)
            picker(L("settings.scan"), .scan, Frequency.scan, config.schedule.scan)
            Toggle(L("settings.watch"), isOn: Binding(get: { config.watch }, set: { v in
                set(.watch, v ? "true" : "false")
            }))
            .disabled(busy || model.engine == nil)
            Text(L("settings.watch_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Picker(L("settings.recent"), selection: Binding(get: { config.recentDays }, set: { v in set(.recentDays, String(v)) })) {
                ForEach(Frequency.recentOptions(current: config.recentDays), id: \.self) { n in Text(t.recentDays(n)).tag(n) }
            }
            .fixedSize()
            .disabled(busy || model.engine == nil)
            Text(L("settings.recent_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Toggle(L("settings.app_versions"), isOn: Binding(get: { config.appVersions }, set: { v in
                set(.appVersions, v ? "true" : "false")
            }))
            .disabled(busy || model.engine == nil)
            Text(L("settings.app_versions_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Toggle(L("settings.all_cves"), isOn: Binding(get: { config.allCVEs }, set: { v in
                set(.allCVEs, v ? "true" : "false")
            }))
            .disabled(busy || model.engine == nil)
            Text(L("settings.all_cves_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Toggle(L("settings.own_version"), isOn: Binding(get: { config.ownVersion }, set: { v in
                set(.ownVersion, v ? "true" : "false")
            }))
            .disabled(busy || model.engine == nil)
            Text(L("settings.own_version_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func picker(_ label: String, _ key: Engine.ConfigKey, _ fixed: [TimeInterval], _ current: String) -> some View {
        let options = Frequency.options(fixed, current: current)
        return Picker(label, selection: Binding(get: { goDuration(current) ?? fixed[0] }, set: { v in
            set(key, Frequency.value(v))
        })) {
            ForEach(options, id: \.self) { v in Text(t.every(v)).tag(v) }
        }
        .fixedSize()
        .disabled(busy || model.engine == nil)
    }

    // MARK: - Claude

    private var claude: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("settings.claude_text")).fixedSize(horizontal: false, vertical: true)
            Text(L("settings.send_to_claude")).font(.headline)
            Picker(L("settings.open_in"), selection: Binding(get: { config.sendToClaude.target == "desktop" ? "desktop" : "off" }, set: { v in
                set(.sendToClaude, v)
            })) {
                ForEach(["desktop", "off"], id: \.self) { v in Text(L("settings.target.\(v)")).tag(v) }
            }
            .fixedSize()
            .disabled(busy || model.engine == nil)
            Text(L("settings.send_to_claude_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text(L("settings.triage")).font(.headline)
            // Triage is not built yet: off and said so.
            Toggle(L("settings.triage"), isOn: .constant(false)).disabled(true)
            Text(L("settings.triage_later")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - General

    private var general: some View {
        VStack(alignment: .leading, spacing: 12) {
            LabeledContent(L("settings.app_version"), value: appVersion)
            LabeledContent(L("settings.engine_version"), value: engineVersion ?? "—")
            Text(L("settings.notifications")).font(.headline)
            // One neutral line: the panel has the note with the button.
            Text(notificationsDenied ? L("settings.notifications_denied") : L("settings.notifications_on"))
                .fixedSize(horizontal: false, vertical: true)
            Text(L("settings.welcome")).font(.headline)
            Text(L("settings.welcome_text")).fixedSize(horizontal: false, vertical: true)
            Button(L("settings.welcome_show")) { model.setup.showAgain() }
            Text(L("settings.uninstall")).font(.headline)
            Text(L("settings.uninstall_text")).fixedSize(horizontal: false, vertical: true)
            Button(L("uninstall.menu")) { Setup.confirmUninstall(model: model) }
        }
        .task { await readGeneral() }
    }

    private var appVersion: String {
        AppVersion.full(Bundle.main.infoDictionary) ?? "—"
    }

    private func readGeneral() async {
        if let engine = model.engine {
            let r = await Runner.run(engine.version())
            if r.ok { engineVersion = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines) }
        }
        // Outside a bundle (swift run) there is no notification centre.
        guard Bundle.main.bundleIdentifier != nil else { return }
        let s = await UNUserNotificationCenter.current().notificationSettings()
        notificationsDenied = s.authorizationStatus == .denied
    }

    // MARK: - Changes

    private func set(_ key: Engine.ConfigKey, _ value: String) {
        guard let engine = model.engine else { return }
        change {
            do {
                let r = await Runner.run(try engine.setConfig(key, value))
                return r.ok ? nil : L("settings.refused", r.message)
            } catch {
                return L("settings.refused", String(describing: error))
            }
        }
    }

    /// Runs a change, then reads config.json again: the window shows what
    /// the engine kept, not what was asked.
    private func change(_ work: @escaping () async -> String?) {
        busy = true
        problem = nil
        Task {
            problem = await work()
            busy = false
            reload()
        }
    }

    private func reload() {
        do {
            config = try model.paths.readConfig()
            model.readShellHistory()
        } catch {
            problem = L("settings.unreadable", String(describing: error))
        }
    }
}
