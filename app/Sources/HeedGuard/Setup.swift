import AppKit
import HeedGuardKit
import ServiceManagement
import SwiftUI
import UserNotifications

/// The first run and uninstalling. The app installs one
/// thing, the LaunchAgent of its bundle, and on uninstall removes it and
/// offers to delete the engine's data.
@MainActor
final class Setup: ObservableObject {
    enum ScanState: Equatable { case waiting, running, done, failed(String) }

    @Published var step = FirstRun.Step.welcome
    /// A line about the agent when it could not be registered or waits for
    /// the user's approval in System Settings.
    @Published private(set) var agentNote: String?
    @Published private(set) var agentNeedsApproval = false
    @Published private(set) var scanState = ScanState.waiting
    @Published private(set) var busy = false
    /// How far the scan of the last step is, and what it is doing.
    @Published private(set) var scan = FirstScan()
    @Published private(set) var progress: EngineProgress?
    /// The steps again, from Settings, on a Mac already set up.
    @Published private(set) var again = false

    /// Why nothing scans on its own, for the panel; nil when the agent is on.
    @Published private(set) var agentOff: String?
    /// Notifications are denied in macOS; nil until it is read.
    @Published private(set) var notificationsDenied: Bool?
    /// The notes the user does not want again, by their IDs.
    @Published private var silenced = Set(UserDefaults.standard.stringArray(forKey: silencedKey) ?? [])
    private static let silencedKey = "silencedNotes"

    /// The switch of the first run: look in the shell's history.
    @Published var useHistory = true
    /// The note that it is read, for a Mac already set up, until answered.
    @Published private(set) var historyNote = UserDefaults.standard.bool(forKey: historyNoteKey)
    private static let historyNoteKey = "shellHistoryNote"

    let model: AppModel
    private var window: NSWindow?

    init(model: AppModel) { self.model = model }

    static var isDone: Bool { UserDefaults.standard.bool(forKey: FirstRun.doneKey) }

    // MARK: - Window

    /// Shows the first-run window. The app has no Dock icon, so it comes to
    /// the front itself.
    func show() {
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 560),
                             styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
            // The title is for VoiceOver and Mission Control only: the
            // screens have their own.
            w.title = L("app.name")
            w.titleVisibility = .hidden
            w.titlebarAppearsTransparent = true
            w.backgroundColor = .textBackgroundColor
            w.isReleasedWhenClosed = false
            w.contentView = NSHostingView(rootView: FirstRunView(setup: self))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    func close() { window?.close() }

    /// "Show the welcome…" in Settings: the same steps from the start, for
    /// real. Each one leaves alone what is already set up, and nothing is
    /// deleted, so closing the window halfway is fine. While its scan goes
    /// on, or before the first run is through, it only brings the window back.
    func showAgain() {
        if Self.isDone, scanState != .running {
            again = true
            step = .welcome
            model.readShellHistory()
            useHistory = model.shellHistory ?? true
            scanState = .waiting
            agentNote = nil
            agentNeedsApproval = false
        }
        show()
    }

    // MARK: - Steps

    /// "Continue" on the welcome: registers the LaunchAgent and opens the
    /// app at login, as the screen announced.
    func registerAgent() {
        let svc = SMAppService.agent(plistName: BundledAgent.plistName)
        do {
            if svc.status != .enabled { try svc.register() }
        } catch {
            agentNote = L("firstrun.agent_failed", (error as NSError).localizedDescription)
        }
        agentNeedsApproval = svc.status == .requiresApproval
        if agentNeedsApproval { agentNote = L("firstrun.agent_approval") }
        // The app opens at login too, so that the icon is back after a
        // restart; the welcome said so.
        let app = SMAppService.mainApp
        do {
            if app.status != .enabled { try app.register() }
        } catch {
            let why = L("firstrun.login_failed", (error as NSError).localizedDescription)
            agentNote = agentNote.map { $0 + "\n\n" + why } ?? why
        }
        step = .folders
        Task { await retirePhase1Agent(say: true) }
    }

    /// Once the bundle's agent runs, the engine removes the agent of the command-line beta
    /// (`heedguard schedule install`), which would scan a second time with a
    /// binary nothing updates. Until then it keeps running: with the
    /// new agent waiting for approval, nothing else would. In the first run
    /// the window says so; later, only the activity log does.
    func retirePhase1Agent(say: Bool) async {
        guard SMAppService.agent(plistName: BundledAgent.plistName).status == .enabled,
              let engine = model.engine else { return }
        let r = await Runner.run(engine.scheduleRetire())
        guard say, r.ok, !r.stdout.isEmpty else { return }
        let line = L("firstrun.old_agent_retired")
        agentNote = agentNote.map { $0 + "\n\n" + line } ?? line
    }

    /// When the app opens, and the panel after it: `register` only at the
    /// first, so that an uninstall under way does not get its agent back.
    func checkAgent(register: Bool) {
        let svc = SMAppService.agent(plistName: BundledAgent.plistName)
        func status() -> BundledAgent.Status {
            switch svc.status {
            case .enabled: .enabled
            case .requiresApproval: .waitsForApproval
            default: .missing
            }
        }
        var next = BundledAgent.atLaunch(welcomeDone: Self.isDone, status())
        var failure: String?
        if next == .register, register {
            do { try svc.register() } catch { failure = L("firstrun.agent_failed", (error as NSError).localizedDescription) }
            next = BundledAgent.atLaunch(welcomeDone: Self.isDone, status())
        }
        switch next {
        case .nothing: agentOff = nil
        case .register: if register { agentOff = failure }
        case .askForApproval: agentOff = L("firstrun.agent_approval")
        }
    }

    /// When the panel opens, and Settings. Outside a bundle (swift run) there
    /// is no notification centre.
    func checkNotifications() async {
        guard Bundle.main.bundleIdentifier != nil else { return }
        let s = await UNUserNotificationCenter.current().notificationSettings()
        notificationsDenied = s.authorizationStatus == .denied
        keepSilenced(PermissionNote.standing(silenced, folders: nil, notificationsDenied: notificationsDenied))
    }

    /// Each findings.json read: a folder that can be read again is no longer
    /// silenced.
    func checkFolders(_ doc: FindingsDocument?) {
        keepSilenced(PermissionNote.standing(silenced, folders: PermissionNote.denied(doc), notificationsDenied: nil))
    }

    /// The note for the panel, if any.
    func note(_ doc: FindingsDocument?) -> PermissionNote? {
        PermissionNote.current(background: agentOff, folders: PermissionNote.denied(doc) ?? [],
                               notificationsDenied: notificationsDenied ?? false, silenced: silenced)
    }

    /// "Do not warn again".
    func silence(_ n: PermissionNote) { keepSilenced(silenced.union(n.ids)) }

    private func keepSilenced(_ ids: Set<String>) {
        guard ids != silenced else { return }
        silenced = ids
        UserDefaults.standard.set(ids.sorted(), forKey: Self.silencedKey)
    }

    func openSettings(_ n: PermissionNote) {
        if case .background = n { return openLoginItems() }
        if let url = n.settings(bundleID: Bundle.main.bundleIdentifier) { NSWorkspace.shared.open(url) }
    }

    func openLoginItems() { SMAppService.openSystemSettingsLoginItems() }

    /// "Continue": the app lists the protected folders now, so that macOS
    /// asks right after the screen said why, and not later while the agent
    /// scans. The permission is the app's, and the engine it starts has it
    /// too. Denied is fine: that folder is not verifiable.
    func allowFolders() {
        busy = true
        // If the engine cannot save it now, nothing is read and the panel
        // tells later.
        let use = useHistory
        noteShellHistory(false)
        Task { await model.useShellHistory(use) }
        let home = FileManager.default.homeDirectoryForCurrentUser
        Task.detached {
            for name in PermissionNote.protectedFolders {
                _ = try? FileManager.default.contentsOfDirectory(atPath: home.appendingPathComponent(name).path)
            }
            await MainActor.run {
                self.busy = false
                self.step = .notifications
            }
        }
    }

    /// "Allow notifications": the system's request comes only now, after
    /// the screen said what they are for. Denied is fine.
    func requestNotifications() {
        guard Bundle.main.bundleIdentifier != nil else { startScan(); return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in
            Task { @MainActor in self.startScan() }
        }
    }

    /// The first scan. The agent's RunAtLoad starts `heedguard run`, which
    /// updates advisories and scans; if it does, the app waits for it,
    /// and otherwise it runs both itself (writers serialize).
    /// When the steps are shown again there are findings already, so the
    /// app always scans.
    func startScan() {
        step = .scanning
        UserDefaults.standard.set(true, forKey: FirstRun.doneKey)
        guard scanState == .waiting else { return }
        scanState = .running
        scan = FirstScan()
        Task {
            let follow = Task { await followProgress() }
            scanState = await runScan()
            follow.cancel()
            progress = nil
            if scanState == .done { model.announce(L("scan.finished", model.verdict)) }
        }
    }

    private func runScan() async -> ScanState {
        if !again { try? await Task.sleep(for: .seconds(3)) }
        await waitForEngine()
        model.reload()
        guard again || model.document == nil else { return .done }
        guard let engine = model.engine else { return .failed(L("panel.no_engine")) }
        _ = await Runner.run(engine.update())
        let r = await Runner.run(engine.scan())
        model.reload()
        return r.ok || (!again && model.document != nil) ? .done : .failed(L("scan.failed", r.message))
    }

    private func followProgress() async {
        while !Task.isCancelled {
            if let p = model.paths.running().first(where: { model.text.progress($0) != nil }) {
                scan.see(p)
                progress = p
            }
            try? await Task.sleep(for: .milliseconds(500))
        }
    }

    /// Reading the Mac runs without the write lock, so a run counts while
    /// it publishes its progress too.
    private func waitForEngine() async {
        while !model.paths.running().isEmpty || EngineLock.isHeld(at: model.paths.lock) {
            try? await Task.sleep(for: .seconds(1))
        }
    }

    // MARK: - The shell's history

    /// When the panel opens. Nothing is read until this note is on screen,
    /// and then it stays until answered.
    func tellShellHistory() {
        model.readShellHistory()
        guard Self.isDone, model.shellHistory == nil, model.engine != nil,
              (try? model.paths.readConfig()) != nil else { return }
        noteShellHistory(true)
        Task { await model.useShellHistory(true) }
    }

    func answerShellHistory(keep: Bool) {
        guard !keep else { return noteShellHistory(false) }
        Task {
            // Refused, the note stays, to try again.
            if let why = await model.useShellHistory(false) { model.problem = why } else { noteShellHistory(false) }
        }
    }

    private func noteShellHistory(_ on: Bool) {
        historyNote = on
        UserDefaults.standard.set(on, forKey: Self.historyNoteKey)
    }

    // MARK: - Uninstall

    /// "Uninstall HeedGuard…": removes the LaunchAgent and the login item
    /// and, if asked,
    /// deletes the engine's data. The app itself goes to the Trash by hand
    /// or with Homebrew; it quits at the end.
    static func confirmUninstall(model: AppModel) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L("uninstall.title")
        alert.informativeText = L("uninstall.message")
        alert.showsSuppressionButton = true
        alert.suppressionButton?.title = L("uninstall.delete_data")
        alert.suppressionButton?.state = .off
        alert.addButton(withTitle: L("uninstall.cancel"))
        alert.addButton(withTitle: L("uninstall.confirm")).hasDestructiveAction = true
        NSApp.activate(ignoringOtherApps: true)
        guard alert.runModal() == .alertSecondButtonReturn else { return }
        let deleteData = alert.suppressionButton?.state == .on
        Task { @MainActor in
            let problems = await uninstall(model: model, deleteData: deleteData)
            let done = NSAlert()
            done.messageText = L("uninstall.done_title")
            done.informativeText = ([deleteData ? L("uninstall.done_deleted") : L("uninstall.done_kept")] + problems)
                .joined(separator: "\n\n")
            done.addButton(withTitle: L("uninstall.quit"))
            NSApp.activate(ignoringOtherApps: true)
            done.runModal()
            NSApplication.shared.terminate(nil)
        }
    }

    /// What went wrong, in the user's words; empty when all went well.
    private static func uninstall(model: AppModel, deleteData: Bool) async -> [String] {
        var problems: [String] = []
        let svc = SMAppService.agent(plistName: BundledAgent.plistName)
        if svc.status != .notRegistered {
            do { try await svc.unregister() } catch {
                if svc.status != .notFound && svc.status != .notRegistered {
                    problems.append(L("uninstall.agent_failed", (error as NSError).localizedDescription))
                }
            }
        }
        let app = SMAppService.mainApp
        if app.status == .enabled || app.status == .requiresApproval {
            do { try await app.unregister() } catch {
                problems.append(L("uninstall.login_failed", (error as NSError).localizedDescription))
            }
        }
        if let engine = model.engine { _ = await Runner.run(engine.scheduleUninstall()) }
        UserDefaults.standard.removeObject(forKey: FirstRun.doneKey)
        guard deleteData else { return problems }
        // A run already going finishes first: nothing starts it again now.
        var waited = 0
        while EngineLock.isHeld(at: model.paths.lock), waited < 60 {
            try? await Task.sleep(nanoseconds: 1_000_000_000)
            waited += 1
        }
        for url in HeedGuardData.folders() where FileManager.default.fileExists(atPath: url.path) {
            do { try FileManager.default.removeItem(at: url) } catch {
                problems.append(L("uninstall.delete_failed", tildePath(url.path), error.localizedDescription))
            }
        }
        return problems
    }
}
