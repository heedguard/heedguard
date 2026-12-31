import AppKit
import HeedGuardKit
import SwiftUI

/// What the panel shows and the engine runs it asks for. It reads
/// findings.json and never writes an engine file: scans and decisions go
/// through the engine's subcommands.
@MainActor
final class AppModel: ObservableObject {
    /// `other`: a scan, update or scheduled run that publishes its
    /// progress; `writing`: the lock held with none, a mute or a setting.
    enum Scanning: Equatable { case idle, ours, other, writing }

    @Published private(set) var panel = Panel(nil, now: Date())
    @Published private(set) var document: FindingsDocument?
    @Published private(set) var now = Date()
    @Published private(set) var scanning = Scanning.idle
    /// What the oldest running scan, update or scheduled run is doing.
    @Published private(set) var running: EngineProgress?
    /// Which row of the panel's header is busy, ours or another run's.
    @Published private(set) var part: RunPart?
    /// A scan has been going on for more than a few seconds, ours or not:
    /// the menu bar icon says so.
    @Published private(set) var longScan = false
    /// The panel when another run started, to say what it changed.
    private var beforeOther: Panel?
    /// The last thing that went wrong, in the user's words.
    @Published var problem: String?
    /// What the last "Check again" found, for the finding it was run on.
    @Published var lastCheck: (id: String, outcome: CheckOutcome)?
    /// The finding a "Check again" is running for.
    @Published private(set) var checking: String?

    /// The bundled engine's version, once it has said it.
    @Published private(set) var engineVersion: String?
    /// The row of a newer HeedGuard. Just upgraded, findings.json is still
    /// the old engine's and offers the installed one.
    var newRelease: NewRelease? { panel.newRelease.flatMap { $0.version == engineVersion ? nil : $0 } }

    /// How "Update" on that row goes.
    @Published private(set) var upgrade = SelfUpgrade.State.idle

    let text = PanelText(L10n.system)
    let paths = EnginePaths.user
    let engine = Engine.locate()
    /// How a line to copy into the terminal calls the engine.
    var terminalName: String { engine?.terminalName() ?? "heedguard" }
    /// config.json's; nil while the user has not been told of it.
    @Published private(set) var shellHistory: Bool?
    /// The section the window "Settings" shows.
    @Published var settingsSection = SettingsView.Section.folders
    private var modified: Date?
    private var timer: Timer?
    /// The first run and uninstalling; it lives as long as the app.
    private(set) lazy var setup = Setup(model: self)
    /// The windows "Activity" and "Settings".
    private(set) lazy var windows = Windows(model: self)

    init() {
        reload()
        // The first run, until it is through once.
        if !Setup.isDone {
            DispatchQueue.main.async { [weak self] in self?.setup.show() }
        } else {
            // An update from the command-line beta, or a retirement a busy engine put off.
            Task {
                setup.checkAgent(register: true)
                await setup.retirePhase1Agent(say: false)
            }
        }
        Task {
            guard let engine else { return }
            let r = await Runner.run(engine.version())
            // "heedguard 0.2.0"
            if r.ok { engineVersion = r.stdout.split(whereSeparator: \.isWhitespace).last.map(String.init) }
        }
        // Every few seconds: the time in the panel, whether another run
        // holds the lock, and whether findings.json changed under us.
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
    }

    private func tick() {
        now = Date()
        let m = (try? FileManager.default.attributesOfItem(atPath: paths.findings.path))?[.modificationDate] as? Date
        if m != modified { reload() }
        refreshRunning()
    }

    /// Reads what the engine is doing. A run started elsewhere (the agent,
    /// the terminal) shows on the buttons and in the summary line, and its
    /// end is announced with what it changed, as "Scan now" does.
    private func refreshRunning() {
        let runs = paths.running()
        running = runs.first { text.progress($0) != nil } ?? runs.first
        let long = runs.contains { $0.isLongScan(now: Date()) }
        if long != longScan { longScan = long }
        guard scanning != .ours else { return }
        let next: Scanning = running != nil ? .other : upgrade == .running || EngineLock.isHeld(at: paths.lock) ? .writing : .idle
        if next == .other, scanning != .other {
            beforeOther = panel
        } else if scanning == .other, next != .other, let before = beforeOther {
            beforeOther = nil
            reload()
            announce(part == .advisories ? text.updateFinished(before: before, after: panel, now: now)
                : text.scanFinished(before: before, after: panel, now: now))
        }
        part = next == .other ? running?.part(after: part) : nil
        scanning = next
    }

    /// The busy buttons' title: an update downloads, the rest scans.
    var busyTitle: String {
        running?.command == "update" ? L("action.updating") : L("action.scanning")
    }

    func reload() {
        now = Date()
        modified = (try? FileManager.default.attributesOfItem(atPath: paths.findings.path))?[.modificationDate] as? Date
        do {
            document = try paths.readFindings()
            if problem?.hasPrefix(unreadablePrefix) == true { problem = nil }
        } catch {
            problem = L("panel.unreadable", String(describing: error))
        }
        panel = Panel(document, now: now)
        if document != nil { setup.checkFolders(document) }
    }

    private var unreadablePrefix: String { L("panel.unreadable", "") }

    var verdict: String { text.verdict(panel, now: now) }

    /// The menu bar icon and its label and tooltip: the verdict, after
    /// "Scanning…" while a long scan goes on.
    var icon: Panel.Icon { panel.icon.shown(longScan: longScan) }
    var iconLabel: String { longScan ? L("action.scanning") + " " + verdict : verdict }

    // MARK: - Scan

    /// "Scan now": runs `scan`, unless a run is already going, which the
    /// button then shows instead.
    func scan() {
        let before = panel
        Task {
            if await runScan() { announce(text.scanFinished(before: before, after: panel, now: now)) }
        }
    }

    /// "Check again" in a finding's detail: the engine reads only what it
    /// is about, and what it found is said in place.
    /// The app runs no fix: it only looks again.
    func check(_ row: Row) {
        let id = row.finding.id, ids = row.findings.map(\.id)
        lastCheck = nil
        checking = id
        Task {
            let ok = await recheck(ids)
            checking = nil
            guard ok else { return }
            let o = CheckOutcome(ids, in: document)
            lastCheck = (id, o)
            announce(text.check(o))
        }
    }

    /// "Check again" in a group: all its findings at once.
    func check(_ g: FindingGroup) {
        let before = panel
        Task {
            if await recheck(g.rows.flatMap(\.findings).map(\.id)) { announce(text.scanFinished(before: before, after: panel, now: now)) }
        }
    }

    private func recheck(_ ids: [String]) async -> Bool {
        var seen = Set<String>()
        guard let engine else { problem = L("panel.no_engine"); return false }
        do {
            let inv = try engine.recheck(findings: ids.filter { seen.insert($0).inserted })
            return await runEngine({ _ in inv }, starting: L("action.checking"), failed: { L("scan.failed", $0) })
        } catch {
            problem = L("scan.failed", String(describing: error))
            return false
        }
    }

    /// Runs `scan` unless a run is already going, which the buttons then
    /// show instead. True when it finished and findings.json is read again.
    private func runScan() async -> Bool { await runEngine { $0.scan() } failed: { L("scan.failed", $0) } }

    /// Downloads the advisories and matches them again, then `then`: what
    /// it changed is already in findings.json, or there was nothing new.
    func update(then: @escaping () -> Void = {}) {
        let before = panel
        Task {
            guard await runEngine({ $0.update() }, part: .advisories, starting: L("action.updating"),
                                  failed: { L("check.update_failed", $0) }) else { return }
            announce(text.updateFinished(before: before, after: panel, now: now))
            then()
        }
    }

    private func runEngine(_ run: (Engine) -> Invocation, part: RunPart = .scan, starting: String = L("action.scanning"),
                           failed: (String) -> String) async -> Bool {
        // While Homebrew replaces the app, its engine may not be there.
        guard scanning == .idle || scanning == .writing, upgrade != .running else { return false }
        guard let engine else { problem = L("panel.no_engine"); return false }
        // Another scan or update going on: the buttons show that one.
        if !paths.running().isEmpty { refreshRunning(); return false }
        scanning = .ours
        self.part = part
        announce(starting)
        // The engine publishes its progress; the summary line follows it.
        let poll = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, self.scanning == .ours else { return }
                self.running = self.paths.running().first { self.text.progress($0) != nil }
            }
        }
        let r = await Runner.run(run(engine))
        poll.cancel()
        scanning = .idle
        self.part = nil
        running = nil
        longScan = false
        reload()
        guard r.ok else {
            problem = failed(r.message)
            announce(problem ?? "")
            return false
        }
        problem = nil
        return true
    }

    // MARK: - Update HeedGuard

    /// Whether "Update" can do it; if not, the command is there to copy.
    func canUpgrade(_ r: NewRelease) -> Bool { SelfUpgrade.invocation(r, app: Bundle.main.bundleURL) != nil }

    /// "Update" on the card of a newer release: runs Homebrew and opens the
    /// new version. Homebrew does not quit the app it runs in, so this one
    /// waits for it. Its output goes to a file, not a pipe: if the user quits
    /// meanwhile, Homebrew goes on and finishes.
    func upgradeSelf(_ r: NewRelease) {
        let app = Bundle.main.bundleURL
        guard upgrade != .running, let inv = SelfUpgrade.invocation(r, app: app) else { return }
        upgrade = .running
        announce(text.upgrade(r, .running).title)
        let before = SelfUpgrade.installed(app)
        Task {
            let (status, output) = await Runner.run(inv, environment: SelfUpgrade.environment(ProcessInfo.processInfo.environment),
                                                    log: HeedGuardData.upgradeLog)
            var why = SelfUpgrade.failure(status: status, output: output, before: before, after: SelfUpgrade.installed(app))
            if why == nil {
                let c = NSWorkspace.OpenConfiguration()
                c.createsNewApplicationInstance = true
                c.activates = false
                do {
                    _ = try await NSWorkspace.shared.openApplication(at: app, configuration: c)
                    NSApplication.shared.terminate(nil)
                    return
                } catch { why = .notReopened }
            }
            upgrade = .failed(version: r.version, why ?? .notReopened)
            // Homebrew takes the agent out before it replaces the app, and may
            // have put the old one back without it.
            setup.checkAgent(register: true)
            let line = text.upgrade(r, upgrade)
            announce([line.title, line.detail].compactMap { $0 }.joined(separator: ". "))
        }
    }

    /// Asks the engine whether an advisory affects the user. Its
    /// exit codes are `status`'s: only 3, or none, is a failure.
    func ask(_ id: String) async -> AdvisoryLookup.Outcome {
        guard let engine else { return .failed(L("panel.no_engine")) }
        do {
            let r = await Runner.run(try engine.check(advisory: id))
            guard [0, 1, 2, 4, 5].contains(r.status) else { return .failed(L("check.failed", r.message)) }
            return .answer(try AdvisoryCheck.read(r.stdout))
        } catch {
            return .failed(L("check.failed", String(describing: error)))
        }
    }

    // MARK: - Decisions

    /// Records a mute or an accepted risk through the engine. Returns the
    /// engine's message when it refused.
    func decide(_ form: MuteForm) async -> String? {
        guard let engine else { return L("panel.no_engine") }
        do {
            // One decision per finding. After one that failed, trying again
            // leaves out those already decided.
            for id in form.findingIDs where form.findingIDs.count == 1 || document?.findings.first(where: { $0.id == id })?.state == "open" {
                let r = await Runner.run(try form.invocation(engine, finding: id, now: Date()))
                reload()
                if !r.ok { return L("mute.failed", r.message) }
            }
            return nil
        } catch {
            return L("mute.failed", String(describing: error))
        }
    }

    /// Confirms a mute from the terminal that waits for the app,
    /// or revokes any decision. Returns the engine's message when it refused.
    func settle(_ decision: String, confirm: Bool) async -> String? {
        guard let engine else { return L("panel.no_engine") }
        do {
            let inv = confirm ? try engine.confirm(decision: decision) : try engine.revoke(decision: decision)
            let r = await Runner.run(inv)
            reload()
            return r.ok ? nil : L(confirm ? "mute.failed" : "settings.refused", r.message)
        } catch {
            return L(confirm ? "mute.failed" : "settings.refused", String(describing: error))
        }
    }

    // MARK: - The shell's history

    func readShellHistory() {
        guard let c = try? paths.readConfig(), c.shellHistory != shellHistory else { return }
        shellHistory = c.shellHistory
    }

    /// The engine brings the findings in line with it at once. Returns its
    /// message when it refused.
    @discardableResult
    func useShellHistory(_ on: Bool) async -> String? {
        guard let engine else { return L("panel.no_engine") }
        defer {
            readShellHistory()
            reload()
        }
        do {
            let r = await Runner.run(try engine.setConfig(.shellHistory, on ? "true" : "false"))
            return r.ok ? nil : L("settings.refused", r.message)
        } catch {
            return L("settings.refused", String(describing: error))
        }
    }

    // MARK: - Copy and announcements

    /// Logs "Send to Claude" through the engine; the app does not write its
    /// files. A log that fails does not stop the user.
    func logSent(_ findings: [String], to place: String) {
        guard let engine, let inv = try? engine.logSentToClaude(findings: findings, to: place) else { return }
        Task { _ = await Runner.run(inv) }
    }

    /// Where "Send to Claude" opens, from config.json; nil when it is off
    /// or no app opens that link.
    /// "Send to Claude…" is offered: the desktop app is chosen and
    /// installed. The terminal only gets "Copy prompt".
    func canSendToClaude() -> Bool {
        let c = (try? paths.readConfig()) ?? EngineConfig.defaults
        return c.sendToClaude.target == "desktop" && ClaudeHandler.app != nil
    }

    func copy(_ s: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(s, forType: .string)
        announce(L("action.copied"))
    }

    /// VoiceOver says it without moving the focus.
    func announce(_ s: String) {
        guard !s.isEmpty else { return }
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested,
                             userInfo: [.announcement: s, .priority: NSAccessibilityPriorityLevel.high.rawValue])
    }
}
