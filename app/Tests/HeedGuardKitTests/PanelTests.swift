import Foundation
import Testing
@testable import HeedGuardKit

// The fixture's "now": 9 Dec 2026, 10:42 UTC, about an hour
// after the scan and 1.5 h after the advisories.
let fixtureNow = parseTime("2026-12-09T10:42:00Z")!
let es = PanelText(L10n(language: "es"))
let en = PanelText(L10n(language: "en"))

func fixture() throws -> FindingsDocument {
    try readFindings(contractFixture("findings-v1.json"))
}

/// The fixture with changes applied to its JSON.
func variant(_ change: (inout [String: Any]) -> Void) throws -> FindingsDocument {
    var doc = try JSONSerialization.jsonObject(with: contractFixture("findings-v1.json")) as! [String: Any]
    change(&doc)
    return try readFindings(JSONSerialization.data(withJSONObject: doc))
}

func findings(_ doc: inout [String: Any], _ change: (inout [String: Any]) -> Void) {
    var list = doc["findings"] as! [[String: Any]]
    for i in list.indices { change(&list[i]) }
    doc["findings"] = list
}

func setCounts(_ doc: inout [String: Any], verdict: String, _ counts: [String: Int]) {
    var summary = doc["summary"] as! [String: Any]
    var c = summary["counts"] as! [String: Int]
    for (k, v) in counts { c[k] = v }
    summary["counts"] = c
    summary["verdict"] = verdict
    doc["summary"] = summary
}

// MARK: - Icon and verdict

@Test func fixtureIsUrgent() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    #expect(p.icon == .urgent)
    #expect(p.verdict == .attention(urgent: 2, warning: 1))
    #expect(p.staleSince == nil)
    #expect(es.verdict(p, now: fixtureNow) == "2 urgentes y 1 aviso.")
    #expect(en.verdict(p, now: fixtureNow) == "2 urgent and 1 warning.")
}

@Test func aKnownUrgentWinsOverStaleData() throws {
    let later = fixtureNow.addingTimeInterval(3 * 86400)
    let p = Panel(try fixture(), now: later)
    #expect(p.icon == .urgent)
    // The oldest part: staging-02, not read since the day before.
    #expect(p.staleSince == parseTime("2026-12-08T09:30:55Z"))
    #expect(es.verdict(p, now: later).hasPrefix("2 urgentes y 1 aviso. Datos de hace 4 días"))
    #expect(en.verdict(p, now: later).hasPrefix("2 urgent and 1 warning. Data from 4 days ago"))
}

@Test func staleDataNeverLooksClear() throws {
    let clear = try variant { d in
        d["findings"] = [[String: Any]]()
        setCounts(&d, verdict: "clear", ["urgent": 0, "warning": 0, "info": 0, "muted": 0, "resolved": 0])
    }
    #expect(Panel(clear, now: fixtureNow).icon == .clear)
    // 24 h without advisories.
    #expect(Panel(clear, now: fixtureNow.addingTimeInterval(23 * 3600)).icon == .stale)
    let warning = try variant { d in setCounts(&d, verdict: "warning", ["urgent": 0]) }
    #expect(Panel(warning, now: fixtureNow).icon == .warning)
    #expect(Panel(warning, now: fixtureNow.addingTimeInterval(23 * 3600)).icon == .stale)
}

@Test func staleIsPerMachine() throws {
    // web-01 was not read for 3 days; the advisories are fresh.
    let doc = try variant { d in
        var scan = d["scan"] as! [String: Any]
        var machines = scan["machines"] as! [[String: Any]]
        machines[1]["scanned_at"] = "2026-12-06T09:30:58Z"
        scan["machines"] = machines
        d["scan"] = scan
        setCounts(&d, verdict: "clear", [:])
    }
    let p = Panel(doc, now: fixtureNow)
    #expect(p.icon == .stale)
    #expect(p.staleSince == parseTime("2026-12-06T09:30:58Z"))
    #expect(p.machines.first { $0.id == "web-01" }?.stale == true)
    #expect(p.machines.first { $0.id == "local" }?.stale == false)
}

@Test func firstScanIsTheFourthState() {
    let p = Panel(nil, now: fixtureNow)
    #expect(p.icon == .stale)
    #expect(es.verdict(p, now: fixtureNow) == "Aún no hay escaneos.")
}

@Test func nothingAffectsOnlyWithoutMutedAcceptedOrOpen() throws {
    let none = try variant { d in
        d["findings"] = [[String: Any]]()
        d["not_verifiable"] = [[String: Any]]()
        setCounts(&d, verdict: "clear", ["urgent": 0, "warning": 0, "info": 0, "not_verifiable": 0, "muted": 0, "resolved": 0])
    }
    #expect(es.verdict(Panel(none, now: fixtureNow), now: fixtureNow) == "Nada que te afecte.")
    #expect(en.verdict(Panel(none, now: fixtureNow), now: fixtureNow) == "Nothing that affects you.")

    // Muted: they still affect you.
    let muted = try variant { d in
        findings(&d) { f in if f["state"] as? String == "open" { f["state"] = "resolved"; f["resolved_at"] = "2026-12-09T09:31:04Z" } }
        setCounts(&d, verdict: "clear", ["urgent": 0, "warning": 0, "info": 0])
    }
    #expect(Panel(muted, now: fixtureNow).verdict == .nothingPending)
    #expect(es.verdict(Panel(muted, now: fixtureNow), now: fixtureNow) == "Nada pendiente.")

    // Accepted risk, nothing muted.
    let accepted = try variant { d in
        d["findings"] = [[String: Any]]()
        setCounts(&d, verdict: "clear", ["urgent": 0, "warning": 0, "info": 0, "muted": 0, "accepted": 1])
    }
    #expect(Panel(accepted, now: fixtureNow).verdict == .nothingPending)

    // Only an informational finding open.
    let info = try variant { d in
        findings(&d) { f in if f["level"] as? String != "info" { f["state"] = "withdrawn" } }
        setCounts(&d, verdict: "clear", ["urgent": 0, "warning": 0, "muted": 0])
    }
    #expect(Panel(info, now: fixtureNow).verdict == .nothingPending)
}

// MARK: - Summary line

@Test func summaryAlwaysNamesNotVerifiableAndMuted() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let line = es.summary(p, now: fixtureNow)
    #expect(line.hasPrefix("Último escaneo hace 1 hora"))
    #expect(line.hasSuffix("3153 paquetes en 3 máquinas · 2 no verificables · 1 silenciado")
        || line.hasSuffix("3.153 paquetes en 3 máquinas · 2 no verificables · 1 silenciado"))
    #expect(en.summary(p, now: fixtureNow).contains("3,153 packages on 3 machines · 2 not verifiable · 1 muted"))
}

// MARK: - Machines and rows

@Test func groupedByMachineThisMacFirst() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    #expect(p.machines.map(\.id) == ["local", "web-01", "staging-02"])
    #expect(p.machines.map(\.headerCount) == [2, 1, 0])
    #expect(es.machineName(p.machines[0]) == "Este Mac")
    #expect(es.machineName(p.machines[1]) == "web-01")
    let local = p.machines[0]
    #expect(local.urgent.map(\.finding.package) == ["colrs-term"])
    #expect(local.warning.map(\.finding.package) == ["undici"])
    #expect(p.machines[2].info.map(\.finding.package) == ["python-multipart"])
    #expect(p.machines[1].notVerifiable.map(\.check) == ["sshd_effective_config"])
}

@Test func serversOrderByTheirWorstLevel() throws {
    // staging-02 gets an urgent: it goes before web-01's warning-free list.
    let doc = try variant { d in
        findings(&d) { f in
            if f["package"] as? String == "libssl3" { f["level"] = "warning" }
            if f["package"] as? String == "python-multipart" { f["level"] = "urgent"; f["counts_for_icon"] = true }
        }
    }
    #expect(Panel(doc, now: fixtureNow).machines.map(\.id) == ["local", "staging-02", "web-01"])
}

@Test func foldsUnderUrgentsOnlyWhenThereAreUrgents() throws {
    #expect(Panel(try fixture(), now: fixtureNow).warningsFolded)
    let doc = try variant { d in
        findings(&d) { f in if f["level"] as? String == "urgent" { f["state"] = "withdrawn" } }
        setCounts(&d, verdict: "warning", ["urgent": 0])
    }
    let p = Panel(doc, now: fixtureNow)
    #expect(!p.warningsFolded)
    #expect(p.verdict == .attention(urgent: 0, warning: 1))
    #expect(es.verdict(p, now: fixtureNow) == "1 aviso.")
}

@Test func foldedLabels() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    #expect(p.infoCount == 1 && p.notVerifiableCount == 2 && p.backgroundCount == 0)
    #expect(es.foldedWarnings(2) == "2 avisos")
    #expect(es.foldedInfo(3) == "3 informativos")
    #expect(es.foldedInfo(1) == "1 informativo")
    #expect(es.foldedNotVerifiable(2) == "2 no verificables")
    #expect(en.foldedNotVerifiable(1) == "1 not verifiable")
}

@Test func backgroundFindingsDoNotMoveTheVerdict() throws {
    // Known before the first scan: open, warning, not counted for the icon.
    let doc = try variant { d in
        findings(&d) { f in if f["package"] as? String == "undici" { f["counts_for_icon"] = false; f["new"] = false } }
    }
    let p = Panel(doc, now: fixtureNow)
    #expect(p.verdict == .attention(urgent: 2, warning: 0))
    #expect(p.backgroundCount == 1)
    #expect(p.machines[0].headerCount == 1)
    #expect(es.foldedBackground(1) == "1 más que no cambia el icono")
}

@Test func testDataHasItsOwnFold() throws {
    let doc = try variant { d in
        findings(&d) { f in
            if f["package"] as? String == "undici" {
                f["counts_for_icon"] = false
                f["level_reasons"] = ["high", "test_data"]
            }
        }
    }
    let p = Panel(doc, now: fixtureNow)
    let mac = p.machines[0]
    #expect(mac.testData.map(\.finding.package) == ["undici"])
    #expect(!mac.warning.contains { $0.finding.package == "undici" })
    #expect(!mac.info.contains { $0.finding.package == "undici" })
    #expect(p.backgroundCount == 0)
    #expect(p.verdict == .attention(urgent: 2, warning: 0))
    #expect(es.foldedTestData(1) == "1 en datos de prueba")
    #expect(en.foldedTestData(3) == "3 in test data")
}

@Test func rowsSayWhatWhereAndWhatToDo() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let colrs = p.machines[0].urgent[0]
    #expect(es.level(colrs.level) == "Urgente")
    #expect(es.title(colrs) == "colrs-term 2.1.4 · paquete malicioso")
    #expect(es.detail(colrs) == "Pudo ejecutarse al instalarse · desinstálalo y rota credenciales")
    #expect(colrs.commands == ["cd -- '/Users/ana/code/tienda-web' && npm uninstall colrs-term"])

    let ssl = p.machines[1].urgent[0]
    #expect(es.title(ssl) == "libssl3 3.0.13-1~deb12u1 · CVE-2026-90002 (crítica)")
    #expect(es.detail(ssl) == "En web-01 · actualiza a 3.0.15-1~deb12u1")
    #expect(en.detail(ssl) == "On web-01 · update to 3.0.15-1~deb12u1")

    // Two locations on this Mac, one without a command: one command shown.
    let undici = p.machines[0].warning[0]
    #expect(en.title(undici) == "undici 6.19.2 · CVE-2026-90003 (high)")
    #expect(undici.commands.count == 1)
    #expect(!undici.onlyMute)

    let multipart = p.machines[2].info[0]
    #expect(multipart.onlyMute)
    #expect(es.detail(multipart) == "En staging-02 · Sin corrección publicada")
}

@Test func notVerifiableRows() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let nv = es.notVerifiable(p.machines[1].notVerifiable[0])
    #expect(nv.title == "sshd_effective_config")
    #expect(nv.detail == "En web-01 · requiere root · no cuenta como correcta")
    let unknown = en.notVerifiable(.init(machine: "local", check: "advisories:runtime", reason: "something_new", detail: "3 packages", detailReasons: nil))
    #expect(unknown.title == "advisories:runtime · 3 packages")
    #expect(unknown.detail == "something_new · not counted as passing")
    // A watched folder macOS would not let the engine read.
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let folder = es.notVerifiable(.init(machine: "local", check: "folder", reason: "not_permitted", detail: home + "/Documents/proyectos", detailReasons: nil))
    #expect(folder.title == "Lockfiles de ~/Documents/proyectos")
    #expect(folder.detail == "macOS no permite leer la carpeta · no cuenta como correcta")
    // One on a disk that is not connected.
    let disk = es.notVerifiable(.init(machine: "local", check: "folder", reason: "missing", detail: "/Volumes/Datos", detailReasons: nil))
    #expect(disk.title == "Lockfiles de /Volumes/Datos")
    #expect(disk.detail == "la carpeta no está (¿disco sin conectar?); se conserva lo último leído · no cuenta como correcta")
}

@Test func aMuteWaitingForConfirmationStaysInTheList() throws {
    let doc = try variant { d in
        findings(&d) { f in
            if f["package"] as? String == "colrs-term" {
                f["state"] = "muted"
                f["decision"] = ["id": "D-5W2N8C3JQA", "action": "mute", "until": "2026-12-20", "pending_confirmation": true]
            }
        }
    }
    let p = Panel(doc, now: fixtureNow)
    #expect(p.machines[0].urgent.map(\.finding.package) == ["colrs-term"])
    #expect(p.muted.map(\.finding.id) == ["F-0M4T6GH2KS"])
}

// MARK: - Resolved

@Test func resolvedStayThirtyDaysWithAShieldUnlessMalicious() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    #expect(p.resolved.map(\.id) == ["F-2RJ7KA1FTW"])
    #expect(p.resolved[0].shield)
    #expect(es.resolution(p.resolved[0]) == "Actualizado: 0.1.7 → 0.1.12")
    #expect(es.resolvedSection(3) == "Resueltos · 3")
    #expect(Panel(try fixture(), now: fixtureNow.addingTimeInterval(31 * 86400)).resolved.isEmpty)

    let malicious = try variant { d in
        findings(&d) { f in
            if f["package"] as? String == "colrs-term" {
                f["state"] = "resolved"
                f["resolved_at"] = "2026-12-09T09:40:00Z"
                f["resolution"] = ["kind": "malicious_uninstalled", "detail": "colrs-term removed"]
            }
        }
    }
    let r = Panel(malicious, now: fixtureNow).resolved
    #expect(r.map(\.id) == ["F-7KQ2M9X4BD", "F-2RJ7KA1FTW"])
    #expect(!r[0].shield)
    #expect(en.resolution(r[0]) == "Malicious package uninstalled: colrs-term removed")
}

/// A hijacked release with a clean one above it: update, and rotate.
@Test func aHijackedReleaseSaysToUpdateAndRotate() throws {
    let doc = try variant { d in
        findings(&d) { f in
            guard f["package"] as? String == "colrs-term" else { return }
            f["fix"] = ["status": "available", "versions": ["2.1.5"]]
            f["locations"] = (f["locations"] as! [[String: Any]]).map { l in
                var l = l
                l["fixed"] = "2.1.5"
                l["install"] = nil
                return l
            }
        }
    }
    let row = Panel(doc, now: fixtureNow).machines[0].urgent[0]
    #expect(es.detail(row) == "actualiza a 2.1.5 · rota credenciales")
    #expect(en.detail(row) == "update to 2.1.5 · rotate credentials")
}

// MARK: - Reading

@Test func readsFractionalSecondsAndRefusesOversizedFiles() throws {
    let doc = try variant { d in d["generated_at"] = "2026-12-11T20:17:09.703818Z" }
    #expect(doc.generatedAt == parseTime("2026-12-11T20:17:09.703Z"))
    #expect(throws: ReadError.tooLarge(bytes: findingsMaxBytes + 1, limit: findingsMaxBytes)) {
        try readFindings(Data(count: findingsMaxBytes + 1))
    }
}

// Outdated casks and apps are one finding per kind, with the list in the
// detail.
@Test func outdatedIsOneRowPerKind() throws {
    let p = Panel(try variant { doc in
        var list = doc["findings"] as! [[String: Any]]
        var f = list.first { ($0["level"] as? String) == "info" }!
        for k in ["ecosystem", "package", "advisories", "fix", "severity"] { f.removeValue(forKey: k) }
        f["id"] = "F-OUTDATED1"
        f["kind"] = "outdated"
        f["check"] = "outdated:cask"
        f["machine"] = "local"
        f["locations"] = [
            ["machine": "local", "path": "/opt/homebrew/Caskroom/kid3/3.9.7", "version": "3.9.7", "package": "kid3", "latest": "3.10.2", "fix_kind": "direct",
             "command": ["template": "brew-upgrade-cask", "text": "brew upgrade --cask 'kid3'"]],
            ["machine": "local", "path": "/opt/homebrew/Caskroom/skim/1.7.6", "version": "1.7.13", "package": "skim", "latest": "1.7.20", "fix_kind": "direct",
             "command": ["template": "brew-upgrade-cask", "text": "brew upgrade --cask 'skim'"]],
        ]
        list.append(f)
        doc["findings"] = list
    }, now: fixtureNow)
    let row = try #require(p.machines[0].info.first { $0.finding.kind == "outdated" })
    #expect(es.title(row) == "2 casks de Homebrew desactualizados")
    #expect(en.title(row) == "2 Homebrew casks out of date")
    #expect(es.detail(row) == "kid3 3.9.7 → 3.10.2, skim 1.7.13 → 1.7.20")
}

private func ownVersion(_ level: String, _ reason: String, state: String = "open", command: Bool = true) throws -> FindingsDocument {
    try variant { doc in
        var list = doc["findings"] as! [[String: Any]]
        var f = list.first { ($0["level"] as? String) == "info" }!
        for k in ["advisories", "fix", "severity"] { f.removeValue(forKey: k) }
        f["id"] = "F-OWNVERSION"
        f["kind"] = "outdated"
        f["check"] = "outdated:heedguard"
        f["ecosystem"] = "HeedGuard"
        f["package"] = "HeedGuard"
        f["machine"] = "local"
        f["level"] = level
        f["level_reasons"] = [reason]
        f["counts_for_icon"] = level == "urgent"
        f["state"] = state
        if state == "resolved" { f["resolved_at"] = "2026-12-09T07:00:00Z" }
        var at: [String: Any] = ["machine": "local", "path": "/Applications/HeedGuard.app", "version": "0.1.0", "package": "HeedGuard",
                                 "latest": "0.2.0", "fix_kind": "direct"]
        if command {
            at["command"] = ["template": "brew-upgrade-cask", "text": "brew upgrade --cask 'heedguard/tap/heedguard'"]
        } else {
            at["command_unavailable"] = "not installed with Homebrew: install HeedGuard 0.2.0 from heedguard/tap"
            at["command_unavailable_reasons"] = [["code": "own_no_cask", "args": ["0.2.0"]]]
        }
        f["locations"] = [at]
        list.append(f)
        doc["findings"] = list
    }
}

private func lists(_ p: Panel) -> [String] {
    p.machines.flatMap { $0.urgent + $0.warning + $0.info + $0.testData }.map(\.finding.id) + p.muted.map(\.finding.id) + p.resolved.map(\.id)
}

// A newer HeedGuard is no problem of the installed one: a row of its own,
// in no list or count, and the verdict and the icon stay.
@Test func newReleaseHasItsOwnRow() throws {
    let before = Panel(try variant { _ in }, now: fixtureNow)
    let p = Panel(try ownVersion("info", "outdated"), now: fixtureNow)
    let r = try #require(p.newRelease)
    #expect(r.command == "brew upgrade --cask 'heedguard/tap/heedguard'")
    #expect(es.newRelease(r).title == "HeedGuard 0.2.0 disponible")
    #expect(en.newRelease(r).title == "HeedGuard 0.2.0 is available")
    #expect(en.newRelease(r).detail == nil)
    #expect(lists(p) == lists(before))
    #expect(p.icon == before.icon && p.verdict == before.verdict && p.infoCount == before.infoCount)
    #expect(before.newRelease == nil)

    let manual = try #require(Panel(try ownVersion("info", "outdated", command: false), now: fixtureNow).newRelease)
    #expect(manual.command == nil)
    #expect(es.newRelease(manual).detail?.contains("0.2.0") == true)
}

// Nor is having upgraded a problem solved: no shield.
@Test func upgradingHeedGuardIsNotResolved() throws {
    let p = Panel(try ownVersion("info", "outdated", state: "resolved"), now: fixtureNow)
    #expect(p.newRelease == nil)
    #expect(!lists(p).contains("F-OWNVERSION"))
    let left = Panel(try ownVersion("urgent", "withdrawn_release", state: "resolved"), now: fixtureNow)
    #expect(left.resolved.contains { $0.id == "F-OWNVERSION" })
}

// The installed one withdrawn is a finding like any other.
@Test func withdrawnOwnVersionIsUrgent() throws {
    let p = Panel(try ownVersion("urgent", "withdrawn_release"), now: fixtureNow)
    #expect(p.newRelease == nil)
    let row = try #require(p.machines[0].urgent.first { $0.finding.check == "outdated:heedguard" })
    #expect(es.title(row) == "HeedGuard 0.1.0 · versión retirada")
    #expect(en.title(row) == "HeedGuard 0.1.0 · withdrawn version")
    #expect(es.detail(row) == "HeedGuard 0.1.0 → 0.2.0")
    #expect(en.explanation(row.finding)?.isEmpty == false)
}

// A runtime line without support is one row per line.
@Test func eolSaysTheLineAndWhereToMove() throws {
    let p = Panel(try variant { doc in
        var list = doc["findings"] as! [[String: Any]]
        var f = list.first { ($0["level"] as? String) == "warning" }!
        for k in ["ecosystem", "advisories", "fix", "severity"] { f.removeValue(forKey: k) }
        f["id"] = "F-EOLNODE18"
        f["kind"] = "eol"
        f["package"] = "node"
        f["check"] = "eol:node:18"
        f["machine"] = "local"
        f["support"] = ["line": "18", "since": "2025-04-30", "move_to": "24"]
        f["locations"] = [["machine": "local", "path": "/Users/ana/.nvm/versions/node/v18.20.4", "version": "18.20.4", "package": "node",
                           "fix_kind": "none", "command_unavailable": "Node.js 18 no longer gets security fixes (since 2025-04-30): move to Node.js 24"]]
        list.append(f)
        doc["findings"] = list
    }, now: fixtureNow)
    let row = try #require(p.machines[0].warning.first { $0.finding.kind == "eol" })
    #expect(es.title(row) == "Node.js 18 · sin soporte")
    #expect(en.title(row) == "Node.js 18 · no longer supported")
    #expect(es.detail(row) == "sin parches de seguridad desde 2025-04-30 · pasa a Node.js 24")
}

// A release published a few days ago says when, and why that matters.
@Test func recentReleaseSaysWhen() throws {
    let p = Panel(try variant { doc in
        var list = doc["findings"] as! [[String: Any]]
        var f = list.first { ($0["level"] as? String) == "warning" }!
        for k in ["advisories", "fix", "severity"] { f.removeValue(forKey: k) }
        f["id"] = "F-RECENT001"
        f["kind"] = "recent"
        f["level"] = "info"
        f["level_reasons"] = ["recent"]
        f["ecosystem"] = "npm"
        f["package"] = "hg-example"
        f["published"] = "2026-12-07T10:00:00Z"
        f["locations"] = [["machine": "local", "path": "/Users/ana/code/web/package-lock.json", "version": "1.2.3", "fix_kind": "none"]]
        list.append(f)
        doc["findings"] = list
    }, now: fixtureNow)
    let row = try #require(p.machines[0].info.first { $0.finding.kind == "recent" })
    #expect(es.title(row) == "hg-example 1.2.3 · recién publicada")
    #expect(en.title(row) == "hg-example 1.2.3 · just published")
    #expect(es.detail(row) == "publicada el 2026-12-07")
    #expect(en.explanation(row.finding)?.contains("not a sign of anything wrong") == true)
}

// With an install script it is a warning, and says so instead.
@Test func recentReleaseWithAScript() throws {
    let p = Panel(try variant { doc in
        var list = doc["findings"] as! [[String: Any]]
        var f = list.first { ($0["level"] as? String) == "warning" }!
        for k in ["advisories", "fix", "severity"] { f.removeValue(forKey: k) }
        f["id"] = "F-RECENT002"
        f["kind"] = "recent"
        f["level_reasons"] = ["install_script", "recent"]
        f["ecosystem"] = "npm"
        f["package"] = "hg-example"
        f["published"] = "2026-12-07T10:00:00Z"
        f["locations"] = [["machine": "local", "path": "/Users/ana/code/web/package-lock.json", "version": "1.2.3", "fix_kind": "none"]]
        list.append(f)
        doc["findings"] = list
    }, now: fixtureNow)
    let row = try #require(p.machines[0].warning.first { $0.finding.kind == "recent" })
    #expect(es.title(row) == "hg-example 1.2.3 · recién publicada")
    #expect(es.detail(row) == "publicada el 2026-12-07, con script de instalación")
    let text = try #require(en.explanation(row.finding))
    #expect(text.contains("a hint, not a proof") && !text.contains("not a sign of anything wrong"))
}

// Each posture rule has a readable title with its ID; a rule the app does
// not know keeps the plain text.
@Test func postureTitlesNameTheRule() throws {
    func row(_ check: String) throws -> Row {
        let p = Panel(try variant { doc in
            var list = doc["findings"] as! [[String: Any]]
            var f = list.first { ($0["level"] as? String) == "warning" }!
            for k in ["ecosystem", "package", "advisories", "fix", "severity"] { f.removeValue(forKey: k) }
            f["id"] = "F-POSTURE\(check)"
            f["kind"] = "posture"
            f["check"] = check
            f["machine"] = "local"
            f["locations"] = [["machine": "local", "path": "/Users/ana/.claude/settings.json", "fix_kind": "none", "command_unavailable": "x"]]
            list.append(f)
            doc["findings"] = list
        }, now: fixtureNow)
        return try #require(p.machines[0].warning.first { $0.finding.kind == "posture" })
    }
    for rule in postureRules {
        let r = try row(rule)
        for t in [es.title(r), en.title(r)] {
            #expect(t.hasSuffix(" (\(rule))") && !t.hasPrefix("posture."), "\(rule): \(t)")
        }
    }
    #expect(es.title(try row("A2")) == "Sin aviso al saltarse los permisos (A2)")
    #expect(en.title(try row("M1")) == "MCP server without a pinned version (M1)")
    #expect(es.title(try row("Z9")) == "Comprobación Z9")
}

// MARK: - Servers

@Test func serversSayWhereToRunAndWhetherTheyWereRead() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let web = try #require(p.machines.first { $0.id == "web-01" })
    let staging = try #require(p.machines.first { $0.id == "staging-02" })
    let mac = try #require(p.machines.first { $0.isLocal })

    // Read in this scan: its distribution and when.
    #expect(!web.readFailed)
    #expect(es.machineStatus(web, now: fixtureNow) == "Debian GNU/Linux 12 (bookworm) · leído hace 1 hora")
    #expect(en.machineStatus(web, now: fixtureNow) == "Debian GNU/Linux 12 (bookworm) · read 1 hour ago")

    // Its command runs inside it, for all its findings.
    #expect(web.command?.text == "sudo apt-get update && sudo apt-get install --only-upgrade 'libssl3' 'openssl'")
    #expect(es.commandLabel(web) == "Ejecútalo en web-01")
    #expect(en.commandLabel(web) == "Run it on web-01")
    // What it does, said before it.
    #expect(es.commandSummary(web) == "Actualiza libssl3 3.0.13-1~deb12u1 → 3.0.15-1~deb12u1 y corrige CVE-2026-90002.")
    #expect(en.commandSummary(web) == "Updates libssl3 3.0.13-1~deb12u1 → 3.0.15-1~deb12u1 and fixes CVE-2026-90002.")
    #expect(es.commandSummary(mac) == nil)
    let row = try #require(web.urgent.first)
    #expect(row.commands == [web.command!.text])
    #expect(es.commandLabel(row) == "Ejecútalo en web-01")

    // Not read: why, and that its findings are from its last full read.
    #expect(staging.readFailed)
    #expect(staging.command == nil)
    #expect(es.machineStatus(staging, now: fixtureNow) ==
        "Ubuntu 24.04.3 LTS · No se pudo leer: ahora mismo no se puede conectar con él. El próximo escaneo lo volverá a intentar. · sus hallazgos son de la lectura anterior")
    #expect(en.machineStatus(staging, now: fixtureNow) ==
        "Ubuntu 24.04.3 LTS · Could not be read: it cannot be reached right now. The next scan will try again. · its findings are from the previous read")

    // This Mac needs no label and no status line.
    #expect(es.machineStatus(mac, now: fixtureNow) == nil)
    #expect(es.commandLabel(mac) == nil)
    #expect(mac.urgent.allSatisfy { es.commandLabel($0) == nil })
}

// Several packages: how many, up to three names, and how many it fixes.
@Test func aServerCommandSaysWhichPackagesItUpdates() throws {
    func server(_ packages: [String], oneAdvisory: Bool = false) throws -> MachineGroup {
        let doc = try variant { d in
            var list = d["findings"] as! [[String: Any]]
            let base = try! #require(list.first { $0["id"] as? String == "F-3HV8RT0QNM" })
            for (i, p) in packages.enumerated().dropFirst() {
                var f = base
                f["id"] = "F-3HV8RT0QN\(i)"
                f["package"] = p
                if !oneAdvisory { f["advisories"] = [["id": "DSA-\(i)", "source": "osv", "modified": "2026-12-01T00:00:00Z"]] }
                f["locations"] = (base["locations"] as! [[String: Any]]).map { l in var l = l; l["package"] = p; return l }
                list.append(f)
            }
            d["findings"] = list
        }
        return try #require(Panel(doc, now: fixtureNow).machines.first { $0.id == "web-01" })
    }
    #expect(es.commandSummary(try server(["libssl3", "openssl"])) == "Actualiza 2 paquetes (libssl3 y openssl) y corrige 2 vulnerabilidades.")
    #expect(en.commandSummary(try server(["libssl3", "openssl", "curl"])) == "Updates 3 packages (curl, libssl3, and openssl) and fixes 3 vulnerabilities.")
    #expect(es.commandSummary(try server(["libssl3", "openssl", "curl", "zlib1g"])) == "Actualiza 4 paquetes (curl, libssl3 y 2 más) y corrige 4 vulnerabilidades.")
    // The same advisory in two packages is one vulnerability.
    #expect(en.commandSummary(try server(["libssl3", "openssl"], oneAdvisory: true)) == "Updates 2 packages (libssl3 and openssl) and fixes CVE-2026-90002.")
}

@Test func aServerLeftOutOrNeverReadSaysSo() throws {
    let doc = try variant { d in
        var scan = d["scan"] as! [String: Any]
        var machines = scan["machines"] as! [[String: Any]]
        machines[1]["status"] = "skipped"
        machines[1]["error"] = "connecting may ask for approval."
        machines[2].removeValue(forKey: "scanned_at")
        machines[2].removeValue(forKey: "distro")
        machines[2]["status"] = "partial"
        machines[2]["error"] = "no package database could be read."
        machines[2].removeValue(forKey: "error_code")
        scan["machines"] = machines
        d["scan"] = scan
    }
    let p = Panel(doc, now: fixtureNow)
    let web = try #require(p.machines.first { $0.id == "web-01" })
    let staging = try #require(p.machines.first { $0.id == "staging-02" })
    #expect(en.machineStatus(web, now: fixtureNow) ==
        "Debian GNU/Linux 12 (bookworm) · Left out of the scheduled scan: connecting may ask for approval. · its findings are from the previous read")
    #expect(es.machineStatus(staging, now: fixtureNow) ==
        "Leído en parte: no package database could be read. · sin leer aún: todavía no hay hallazgos")
}

// MARK: - Order

/// The same cases as TestSortWorstFirst of internal/findings.
@Test func insideALevelTheWorstGoesFirst() throws {
    let doc = try variant { d in
        let list = d["findings"] as! [[String: Any]]
        let base = list.first { ($0["kind"] as? String) == "advisory" }!
        func make(_ id: String, _ package: String, _ extra: [String: Any]) -> [String: Any] {
            var f = base
            f["id"] = id
            f["package"] = package
            f["level"] = "warning"
            f["state"] = "open"
            f["counts_for_icon"] = true
            f["level_reasons"] = [String]()
            f["advisories"] = [["id": "A-\(id)", "source": "osv", "modified": "2026-12-01T00:00:00Z"]]
            for k in ["severity", "kev", "decision"] { f[k] = nil }
            return f.merging(extra) { $1 }
        }
        func text(_ s: String) -> [String: Any] { ["severity": ["text": s]] }
        d["findings"] = [
            make("F-01", "unscored", ["level_reasons": ["unscored"]]),
            make("F-02", "low", text("LOW")),
            make("F-03", "zlib", text("HIGH")),
            make("F-04", "scored", ["severity": ["cvss_vector": "CVSS:3.1/x", "cvss_score": 9.8, "text": "LOW"]]),
            make("F-06", "bash", text("HIGH")),
            make("F-05", "bash", text("HIGH")),
            make("F-07", "exposed", ["level_reasons": ["exposed"], "severity": ["text": "MODERATE"]]),
            make("F-08", "kev", ["kev": ["added": "2026-01-01"]]),
        ]
    }
    let order = Panel(doc, now: fixtureNow).machines.flatMap(\.warning).map(\.finding.id)
    #expect(order == ["F-08", "F-07", "F-04", "F-05", "F-06", "F-03", "F-02", "F-01"])
}

/// Homebrew's advisories have a score and no word for it, and an ID of
/// their own that repeats the package and the advisory's.
@Test func aHomebrewAdvisoryIsTitledLikeTheOneItComesFrom() throws {
    func title(_ aliases: [String], _ severity: [String: Any]) throws -> String {
        let doc = try variant { d in findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
            f["package"] = "python-setuptools"
            f["advisories"] = [["id": aliases[0], "source": "homebrew"]]
            f["aliases"] = aliases
            f["severity"] = severity
        } }
        let row = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first { $0.finding.id == "F-9ZC1WE5YPA" })
        return String(es.title(row).split(separator: "·")[1].dropFirst())
    }
    let ghsa = ["BREW-python-setuptools-GHSA-ab12-cd34-ef56", "GHSA-ab12-cd34-ef56"]
    #expect(try title(ghsa, ["cvss_vector": "CVSS:4.0/", "cvss_score": 1]) == "GHSA-ab12-cd34-ef56 (baja)")
    #expect(try title(ghsa, ["cvss_vector": "CVSS:4.0/", "cvss_score": 0]) == "GHSA-ab12-cd34-ef56")
    #expect(try title(["BREW-a-CVE-2026-1", "CVE-2026-1"], ["cvss_vector": "CVSS:4.0/", "cvss_score": 7.7]) == "CVE-2026-1 (alta)")
    #expect(try title(["BREW-a-1"], ["text": "MEDIUM"]) == "BREW-a-1 (moderada)")
    // The word of the source wins over the score.
    #expect(try title(["CVE-2026-1"], ["cvss_vector": "CVSS:4.0/", "cvss_score": 9.4, "text": "MODERATE"]) == "CVE-2026-1 (moderada)")
    #expect(try title(["BREW-a-1"], ["text": "UNKNOWN"]) == "BREW-a-1")
}
