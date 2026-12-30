import Foundation
import Testing
@testable import HeedGuardKit

// What VoiceOver reads and announces (Accessibility).

@Test func rowIsReadWholeInSentences() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let mac = try #require(p.machines.first { $0.isLocal })
    #expect(es.accessibilityLabel(mac.urgent[0])
        == "Urgente. colrs-term 2.1.4, paquete malicioso, en este Mac. Pudo ejecutarse al instalarse, desinstálalo y rota credenciales.")
    #expect(es.accessibilityLabel(mac.warning[0]) == "Aviso. undici 6.19.2, CVE-2026-90003 (alta), en este Mac. Actualiza a 6.21.1.")
    let web = try #require(p.machines.first { $0.id == "web-01" })
    #expect(en.accessibilityLabel(web.urgent[0]).hasPrefix("Urgent. libssl3 3.0.13-1~deb12u1, CVE-2026-90002 (critical), on web-01. Update to"))
}

@Test func labelsHaveNoGlyphsOrSeparators() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    for t in [es, en] {
        for g in p.machines {
            for r in g.urgent + g.warning + g.info {
                let s = t.accessibilityLabel(r)
                #expect(!s.contains("·"), "\(s)")
                #expect(s.hasPrefix(t.level(r.level) + ". "), "\(s)")
            }
        }
    }
}

@Test func machineHeadingCountsUrgentsAndWarnings() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    #expect(p.machines.map(es.heading) == ["Este Mac, 1 urgente y 1 aviso", "web-01, 1 urgente", "staging-02"])
    #expect(en.heading(p.machines[0]) == "This Mac, 1 urgent and 1 warning")
}

@Test func foldSaysItsState() {
    #expect(es.fold(es.foldedInfo(3), open: false) == "3 informativos, plegado")
    #expect(en.fold(en.foldedWarnings(2), open: true) == "2 warnings, expanded")
}

@Test func scanFinishedSaysWhatIsLeftOrNoChanges() throws {
    let before = Panel(try fixture(), now: fixtureNow)
    #expect(es.scanFinished(before: before, after: before, now: fixtureNow) == "Escaneo terminado, sin cambios")
    #expect(es.scanFinished(before: nil, after: before, now: fixtureNow) == "Escaneo terminado: 2 urgentes y 1 aviso")
    // A fixed finding is a change.
    let fewer = Panel(try variant { doc in
        doc["findings"] = (doc["findings"] as! [[String: Any]]).filter { ($0["package"] as? String) != "undici" }
        setCounts(&doc, verdict: "urgent", ["warning": 0])
    }, now: fixtureNow)
    #expect(en.scanFinished(before: before, after: fewer, now: fixtureNow) == "Scan finished: 2 urgent")
    // The first scan is never "no changes".
    let first = Panel(nil, now: fixtureNow)
    #expect(es.scanFinished(before: first, after: first, now: fixtureNow) != "Escaneo terminado, sin cambios")
}

// MARK: - Keyboard order

@Test func focusStartsAtTheVerdictAndFollowsTheList() throws {
    let doc = try fixture()
    let p = Panel(doc, now: fixtureNow)
    #expect(p.warningsFolded)
    let order = PanelFocus.order(p, sites: doc.sites, open: [], text: en)
    let mac = p.machines[0]
    #expect(order.first == .verdict)
    #expect(order[1] == .item(mac.urgent[0].id))
    // With an urgent, the Mac's warnings are one folded row until opened.
    #expect(order[2] == .fold(PanelFocus.fold(mac.id, "warning")))
    #expect(!order.contains(.item(mac.warning[0].id)))
    let opened = PanelFocus.order(p, sites: doc.sites, open: [PanelFocus.fold(mac.id, "warning")], text: en)
    #expect(opened[3] == .item(mac.warning[0].id))
    #expect(Set(order).count == order.count)
}

@Test func arrowsStepAndStopAtTheEnds() {
    let order: [FocusTarget] = [.verdict, .item("a"), .fold("m/info")]
    #expect(PanelFocus.step(order, from: nil, by: 1) == .verdict)
    #expect(PanelFocus.step(order, from: .verdict, by: 1) == .item("a"))
    #expect(PanelFocus.step(order, from: .item("a"), by: -1) == .verdict)
    #expect(PanelFocus.step(order, from: .verdict, by: -1) == .verdict)
    #expect(PanelFocus.step(order, from: .fold("m/info"), by: 1) == .fold("m/info"))
}

@Test func foldsShowAPageAtATime() throws {
    let doc = try fixture()
    let p = Panel(doc, now: fixtureNow)
    let staging = try #require(p.machines.first { $0.id == "staging-02" })
    let id = PanelFocus.fold(staging.id, "info")
    #expect(PanelFocus.order(p, sites: doc.sites, open: [id], text: en).contains(.item(staging.info[0].id)))
    #expect(!PanelFocus.order(p, sites: doc.sites, open: [id], shown: [id: 0], text: en).contains(.item(staging.info[0].id)))
}

@Test func showMoreIsInTheOrderWhenRowsAreLeft() throws {
    let doc = try fixture()
    let p = Panel(doc, now: fixtureNow)
    let staging = try #require(p.machines.first { $0.id == "staging-02" })
    let id = PanelFocus.fold(staging.id, "info")
    #expect(PanelFocus.order(p, sites: doc.sites, open: [id], shown: [id: 0], text: en).contains(.more(id)))
    #expect(!PanelFocus.order(p, sites: doc.sites, open: [id], text: en).contains(.more(id)))
}

@Test func thePanelResetsAfterFiveMinutesHidden() {
    let t = Date(timeIntervalSince1970: 1_800_000_000)
    #expect(!PanelFocus.resets(hidden: nil, now: t))
    #expect(!PanelFocus.resets(hidden: t.addingTimeInterval(-299), now: t))
    #expect(PanelFocus.resets(hidden: t.addingTimeInterval(-300), now: t))
}
