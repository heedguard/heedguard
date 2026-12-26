import Foundation
import Testing
@testable import HeedGuardKit

// Urgent notifications.

@Test func eachUrgentIsNotifiedOnce() throws {
    let doc = try fixture()
    let first = UrgentNotes.plan(doc, notified: [], text: es)
    #expect(first.notes.count == 2)
    let mac = try #require(first.notes.first { $0.title.contains("colrs-term") })
    #expect(mac.title == "Urgente: colrs-term 2.1.4 · paquete malicioso")
    #expect(mac.body.hasPrefix("Este Mac · "))
    #expect(first.notes.contains { $0.body.hasPrefix("En web-01 · ") })
    // The next scan with the same urgents notifies nothing.
    let second = UrgentNotes.plan(doc, notified: first.notified, text: es)
    #expect(second.notes.isEmpty)
    #expect(second.notified == first.notified)
}

@Test func warningsAndBackgroundUrgentsAreNotNotified() throws {
    let doc = try variant { d in findings(&d) { f in f["counts_for_icon"] = false } }
    #expect(UrgentNotes.plan(doc, notified: [], text: en).notes.isEmpty)
}

@Test func theNotifiedSetForgetsFindingsThatAreGone() throws {
    let doc = try fixture()
    let r = UrgentNotes.plan(doc, notified: ["F-GONE000000"], text: en)
    #expect(!r.notified.contains("F-GONE000000"))
}

@Test func manyNewUrgentsGoInOneNotification() throws {
    let doc = try variant { d in
        var list = d["findings"] as! [[String: Any]]
        let urgent = list.first { ($0["level"] as? String) == "urgent" && ($0["state"] as? String) == "open" }!
        for i in 0..<4 {
            var c = urgent
            c["id"] = "F-COPY00000\(i)"
            list.append(c)
        }
        d["findings"] = list
    }
    let r = UrgentNotes.plan(doc, notified: [], text: en)
    #expect(r.notes.count == 1)
    #expect(r.notes[0].title == "6 urgent findings")
    #expect(r.notes[0].body.hasSuffix("and 3 more"))
    #expect(r.notified.count == 6)
}

@Test func aMutedUrgentAlwaysSaysSo() throws {
    let doc = try fixture()
    let p = Panel(doc, now: fixtureNow)
    let m = try #require(p.muted.first?.finding.decision)
    let note = try #require(UrgentNotes.muted(doc, decision: m.id, text: es))
    #expect(note.title == "Se ha silenciado un hallazgo urgente")
    #expect(note.body.hasSuffix("Silenciado hasta 2026-12-31"))
    #expect(UrgentNotes.muted(doc, decision: "D-NONE", text: es) == nil)
}

// An urgent that comes back is notified again.
@Test(arguments: ["resolved", "muted"]) func anUrgentThatComesBackIsNotifiedAgain(state: String) throws {
    let doc = try fixture()
    let first = UrgentNotes.plan(doc, notified: [], text: es)
    let id = try #require(first.notes.first).id
    let away = try variant { d in findings(&d) { f in
        if (f["id"] as? String) == id { f["state"] = state; f["counts_for_icon"] = false }
    } }
    let between = UrgentNotes.plan(away, notified: first.notified, text: es)
    #expect(between.notes.isEmpty && !between.notified.contains(id))
    #expect(UrgentNotes.standing(away, notified: first.notified) == between.notified)
    let back = UrgentNotes.plan(doc, notified: between.notified, text: es)
    #expect(back.notes.map(\.id) == [id])
    #expect(UrgentNotes.plan(doc, notified: back.notified, text: es).notes.isEmpty)
}

// A mute that waits for confirmation still counts: revoking it says nothing new.
@Test func aPendingMuteIsNotNotifiedAgain() throws {
    let doc = try fixture()
    let first = UrgentNotes.plan(doc, notified: [], text: es)
    let id = try #require(first.notes.first).id
    let pending = try variant { d in findings(&d) { f in if (f["id"] as? String) == id { f["state"] = "muted" } } }
    #expect(UrgentNotes.plan(pending, notified: first.notified, text: es).notified == first.notified)
}
