import Foundation
import Testing
@testable import HeedGuardKit

// The header's rows. The fixture's scan ended at 09:31:04Z and its
// advisories are of 09:14:02Z.

private func with(scan: String? = nil, machine: Int? = nil, read: String? = nil, advisories: String?? = nil) throws -> FindingsDocument {
    try variant { d in
        var s = d["scan"] as! [String: Any]
        var ms = s["machines"] as! [[String: Any]]
        ms[2]["scanned_at"] = "2026-12-09T09:30:55Z" // read, like the others
        if let scan {
            s["finished_at"] = scan
            for i in ms.indices { ms[i]["scanned_at"] = scan }
        }
        if let machine { ms[machine]["scanned_at"] = read }
        s["machines"] = ms
        d["scan"] = s
        if let advisories {
            var a = d["advisories"] as! [String: Any]
            a["updated_at"] = advisories
            d["advisories"] = a
        }
    }
}

@Test func theFirstLineIsTheVerdictAndTheCounts() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let e = en.headline(p), s = es.headline(p)
    #expect(e.verdict == "2 urgent and 1 warning" && s.verdict == "2 urgentes y 1 aviso")
    #expect(e.counts == "2 not verifiable · 1 muted · 3,153 packages")
    #expect(s.counts.hasPrefix("2 no verificables · 1 silenciado · 3"))
    // The age of the data is in its row, not here; the icon still says it.
    let later = fixtureNow.addingTimeInterval(3 * 86400)
    let old = Panel(try fixture(), now: later)
    #expect(en.headline(old).verdict == "2 urgent and 1 warning")
    #expect(en.verdict(old, now: later).contains("Data from"))
    // Before the first scan there is nothing to count.
    let none = en.headline(Panel(nil, now: fixtureNow))
    #expect(none.verdict == "No scan yet" && none.counts.isEmpty)
}

@Test func eachRowSaysItsOwnTime() throws {
    // Advisories older than the scan: the scan does not make them recent.
    let p = Panel(try with(advisories: "2026-12-08T20:31:04Z"), now: fixtureNow)
    let scan = es.scanLine(p, now: fixtureNow), db = es.advisoriesLine(p, now: fixtureNow)
    #expect(scan.text == "Escaneado hace 1 hora" && !scan.stale)
    #expect(db.text.hasPrefix("Base de datos actualizada hace 1") && !db.stale)
    #expect(scan.exact != nil && db.exact != nil && scan.exact != db.exact)
    #expect(en.scanLine(p, now: fixtureNow).text == "Scanned 1 hour ago")
}

@Test func onlyThePartOutOfDateStandsOut() throws {
    let db = Panel(try with(advisories: "2026-12-07T09:31:04Z"), now: fixtureNow)
    #expect(es.advisoriesLine(db, now: fixtureNow).stale)
    #expect(es.advisoriesLine(db, now: fixtureNow).text == "Base de datos caducada (hace 2 días)")
    #expect(!es.scanLine(db, now: fixtureNow).stale)

    let scan = Panel(try with(scan: "2026-12-06T09:31:04Z"), now: fixtureNow)
    #expect(en.scanLine(scan, now: fixtureNow).text == "Scan out of date (3 days ago)")
    #expect(en.scanLine(scan, now: fixtureNow).stale && !en.advisoriesLine(scan, now: fixtureNow).stale)

    // A recent scan that could not read a server names it.
    let server = Panel(try with(machine: 1, read: "2026-12-06T09:30:58Z"), now: fixtureNow)
    #expect(en.scanLine(server, now: fixtureNow).text == "web-01 last read 3 days ago")
    #expect(en.scanLine(server, now: fixtureNow).stale)
    #expect(en.scanLine(server, now: fixtureNow).exact?.hasSuffix(" · Scanned 1 hour ago") == true)
}

@Test func noDateIsMadeUp() throws {
    let none = Panel(nil, now: fixtureNow)
    #expect(es.scanLine(none, now: fixtureNow) == StatusLine(text: "Aún sin escanear", stale: false, exact: nil))
    #expect(es.advisoriesLine(none, now: fixtureNow) == StatusLine(text: "Base de datos sin descargar", stale: false, exact: nil))
    let p = Panel(try with(advisories: .some(nil)), now: fixtureNow)
    let line = en.advisoriesLine(p, now: fixtureNow)
    #expect(line.text == "Advisory database not downloaded" && line.stale && line.exact == nil)
}

@Test func aRunShowsInItsOwnRow() {
    func p(_ command: String, _ phase: String) -> EngineProgress {
        EngineProgress(pid: 1, command: command, phase: phase, source: "npm", done: 1, total: 4, startedAt: fixtureNow)
    }
    #expect(p("scan", "match").part() == .scan)
    // An update matches again what it brought: still its row.
    #expect(p("update", "match").part() == .advisories)
    // The scheduled run goes from one to the other.
    #expect(p("run", "advisories").part() == .advisories)
    #expect(p("run", "inventory").part() == .scan && p("run", "servers").part() == .scan)
    #expect(p("run", "match").part(after: .advisories) == .advisories && p("run", "match").part(after: .scan) == .scan)
    #expect(en.busyLine(.advisories, p("update", "advisories")) == "Updating database (2 of 4)…")
    #expect(en.busyLine(.scan, p("scan", "starting")) == "Scanning…")
    #expect(en.busyLine(.advisories, nil) == "Updating database…")
    // Another run's progress is not this row's.
    #expect(en.busyLine(.scan, p("update", "advisories")) == "Scanning…")
}

@Test func anUpdateSaysWhatItChanged() throws {
    let now = fixtureNow
    let p = Panel(try fixture(), now: now)
    #expect(es.updateFinished(before: p, after: p, now: now) == "Base de datos actualizada, sin cambios")
    #expect(en.updateFinished(before: nil, after: p, now: now) == "Database updated: 2 urgent and 1 warning")
}
