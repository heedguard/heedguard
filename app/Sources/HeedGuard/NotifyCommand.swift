import Foundation
import HeedGuardKit
import UserNotifications

/// The flags the engine runs after it writes findings.json,
/// so notifications come with the app's name and in the user's
/// language even when the app is closed:
///
///   --notify             the open urgent findings not yet notified
///   --notify-muted ID    the urgent finding decision ID muted
///
/// Each posts, waits for the system to take it and exits.
enum NotifyCommand {
    /// The urgents already notified, in the app's own defaults.
    static let notifiedKey = "notifiedUrgent"

    static func runIfRequested(_ args: [String]) {
        guard let i = args.firstIndex(where: { $0 == "--notify" || $0 == "--notify-muted" }) else { return }
        let text = PanelText(L10n.system)
        let doc = try? EnginePaths.user.readFindings()
        var notes: [UrgentNote] = []
        if args[i] == "--notify-muted" {
            if i + 1 < args.count, let n = UrgentNotes.muted(doc, decision: args[i + 1], text: text) { notes = [n] }
            // Muted and undone before the next scan, it is notified again.
            if let before = UserDefaults.standard.stringArray(forKey: notifiedKey) {
                UserDefaults.standard.set(UrgentNotes.standing(doc, notified: Set(before)).sorted(), forKey: notifiedKey)
            }
        } else {
            let defaults = UserDefaults.standard
            let before = defaults.stringArray(forKey: notifiedKey)
            let plan = UrgentNotes.plan(doc, notified: Set(before ?? []), text: text)
            // The first time, what is already there was seen in the app's
            // first run: only what comes later is notified.
            if before != nil { notes = plan.notes }
            if doc != nil { defaults.set(plan.notified.sorted(), forKey: notifiedKey) }
        }
        post(notes)
        exit(0)
    }

    /// Without permission nothing is asked here: an urgent shows only in
    /// the icon, and Settings says so.
    private static func post(_ notes: [UrgentNote]) {
        guard !notes.isEmpty, Bundle.main.bundleIdentifier != nil else { return }
        let center = UNUserNotificationCenter.current()
        let done = DispatchSemaphore(value: 0)
        center.getNotificationSettings { s in
            guard s.authorizationStatus == .authorized || s.authorizationStatus == .provisional else {
                done.signal()
                return
            }
            let group = DispatchGroup()
            for n in notes {
                let c = UNMutableNotificationContent()
                c.title = n.title
                c.body = n.body
                c.sound = .default
                group.enter()
                center.add(UNNotificationRequest(identifier: n.id, content: c, trigger: nil)) { _ in group.leave() }
            }
            group.notify(queue: .global()) { done.signal() }
        }
        _ = done.wait(timeout: .now() + 10)
    }
}
