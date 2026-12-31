import Foundation
import Testing
@testable import HeedGuardKit

private func row(_ id: String, machine: String? = nil) throws -> Row {
    let p = Panel(try fixture(), now: fixtureNow)
    let rows = p.machines.flatMap { $0.urgent + $0.warning + $0.info }
    return try #require(rows.first { $0.finding.id == id && (machine == nil || $0.machine == machine) })
}

private let utc: Calendar = {
    var c = Calendar(identifier: .gregorian)
    c.timeZone = TimeZone(identifier: "UTC")!
    return c
}()

// MARK: - Detail

@Test func detailListsTheMachinesLocationsAndCopiesEveryCommand() throws {
    let d = FindingDetail(try row("F-9ZC1WE5YPA"))
    #expect(d.locations.map(\.path) == ["/Users/ana/code/tienda-web/package-lock.json", "/Users/ana/code/old-landing/pnpm-lock.yaml"])
    #expect(d.locations[0].command == "cd -- '/Users/ana/code/tienda-web' && npm update undici")
    #expect(d.locations[1].command == nil)
    #expect(d.locations[1].commandUnavailable == "pnpm v9.0 lockfiles do not record transitive ranges")
    #expect(es.unavailable(d.locations[1]) == "Sin comando: los lockfiles de pnpm v9.0 no guardan los rangos de las dependencias transitivas")
    #expect(en.unavailable(d.locations[1]) == "No command: pnpm v9.0 lockfiles do not record transitive ranges")
    #expect(d.canDecide && !d.pendingConfirmation)
}

@Test func identifiersPutCVEsFirstAndRepeatNone() throws {
    #expect(FindingDetail(try row("F-3HV8RT0QNM")).identifiers == ["CVE-2026-90002", "DSA-6101-1"])
    #expect(FindingDetail(try row("F-9ZC1WE5YPA")).identifiers == ["CVE-2026-90003", "GHSA-ab12-cd34-ef56"])
    #expect(FindingDetail(try row("F-7KQ2M9X4BD")).identifiers == ["MAL-2026-99901"])
}

/// A macOS update has hundreds: the one in KEV and the one its
/// severity comes from are on top, and the rest folds.
@Test func manyIdentifiersFoldWithTheImportantOnesFirst() throws {
    let cves = (1...266).map { String(format: "CVE-2026-%05d", $0) }
    func detail(_ aliases: [String]) throws -> FindingDetail {
        let doc = try variant { d in findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
            f["aliases"] = aliases
            f["advisories"] = [["id": "SOFA-macOS-27.3", "source": "sofa"]]
            f["kev"] = ["added": "2026-12-01", "ids": ["CVE-2026-00200"]]
            f["severity"] = ["text": "HIGH", "from": "CVE-2026-00150"]
        } }
        return FindingDetail(try #require(Panel(doc, now: fixtureNow).machines[0].warning.first))
    }
    let d = try detail(cves)
    #expect(Array(d.mainIdentifiers) == ["CVE-2026-00200", "CVE-2026-00150", "SOFA-macOS-27.3", "CVE-2026-00001", "CVE-2026-00002", "CVE-2026-00003"])
    #expect(d.otherIdentifiers.count == 261 && Set(d.identifiers).count == 267)
    #expect(d.row.advisoryID == "CVE-2026-00200")
    #expect(es.claudePrompt(ClaudeSend(d.row.finding)).contains("CVE-2026-00200, CVE-2026-00150, SOFA-macOS-27.3, CVE-2026-00001, CVE-2026-00002 y 262 más"))

    let few = try detail(["CVE-2026-00150", "CVE-2026-00200", "CVE-2026-00001", "CVE-2026-00002", "CVE-2026-00003"])
    #expect(few.mainIdentifiers.count == 6 && few.otherIdentifiers.isEmpty)
    #expect(!es.claudePrompt(ClaudeSend(few.row.finding)).contains("y 0 más"))
}

@Test func factsSayVersionsSeverityAndWhenItWasSeen() throws {
    let d = FindingDetail(try row("F-9ZC1WE5YPA"))
    #expect(es.facts(d) == "Instalada 6.19.2 · Corregida en 6.21.1 · Severidad alta · Detectado el 6 dic 2026")
    #expect(en.facts(d) == "Installed 6.19.2 · Fixed in 6.21.1 · Severity high · Detected on Dec 6, 2026")
    // No fix: the ecosystem instead.
    let nofix = FindingDetail(try row("F-6PB3XD8VWE"))
    #expect(es.facts(nofix).contains("Ecosistema PyPI"))
    #expect(!es.facts(nofix).contains("Corregida"))
}

/// Each installed branch has its own fixed version: none is given for all of
/// them (vite, CVE-2025-31125).
@Test func everyLocationSaysTheVersionThatFixesIt() throws {
    let doc = try variant { d in findings(&d) { f in
        guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
        f["package"] = "vite"
        f["fix"] = ["status": "available", "versions": ["4.5.11", "5.4.16"]]
        func loc(_ v: String, _ rest: [String: Any]) -> [String: Any] {
            ["machine": "local", "site": "s1", "path": "/Users/ana/code/web/package-lock.json", "version": v, "fix_kind": "direct"]
                .merging(rest) { $1 }
        }
        f["locations"] = [
            loc("3.2.5", ["fixed": "4.5.11", "fixed_major": true, "command_unavailable": "x",
                          "command_unavailable_reasons": [["code": "range_parent", "args": ["vite", "4.5.11", "vitest"]]]]),
            loc("4.5.9", ["fixed": "4.5.11", "command": ["template": "npm-update-package", "text": "npm update 'vite'"]]),
            loc("5.0.12", ["fixed": "5.4.16", "command": ["template": "npm-install", "text": "npm install 'vite@5.4.16'"]]),
        ]
    } }
    let r = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first { $0.id.hasPrefix("F-9ZC1WE5YPA") })
    #expect(es.title(r) == "vite · CVE-2026-90003 (alta)")
    #expect(es.detail(r) == "la corrección depende de la versión instalada")
    let d = FindingDetail(r)
    #expect(es.facts(d).hasPrefix("3 versiones instaladas · Cada versión tiene su corrección · "))
    #expect(d.locations.map { es.versions($0) } == [
        "3.2.5 → 4.5.11 · cambia de versión mayor: la instalada no tiene corrección", "4.5.9 → 4.5.11", "5.0.12 → 5.4.16"])
    #expect(en.versions(d.locations[0]) == "3.2.5 → 4.5.11 · new major version: the installed one has no fix")

    let p = en.claudePrompt(ClaudeSend(r.finding))
    #expect(p.contains("- **Fixed in:** depends on the installed version; each location says which"))
    #expect(p.contains("(3.2.5 → 4.5.11, new major version: the installed one has no fix)\n\n**HeedGuard's note:** No command: "))
    #expect(p.contains("`vitest`"))
    #expect(p.contains("(5.0.12 → 5.4.16)\n\n```sh\nnpm install 'vite@5.4.16'"))
}

/// A finding in a project and in test data: the project's location
/// is the one to fix, everywhere.
@Test func testDataOfAMixedFindingGoesApart() throws {
    let doc = try variant { d in findings(&d) { f in
        guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
        var locs = f["locations"] as! [[String: Any]]
        locs[1] = ["machine": "local", "site": "s2", "path": "/Users/ana/code/tool/testdata/package-lock.json", "version": "5.0.0",
                   "fixed": "5.28.5", "fix_kind": "direct", "test_data": true,
                   "command": ["template": "npm-install", "text": "npm install 'undici@5.28.5'"]]
        f["locations"] = locs
        f["fix"] = ["status": "available", "versions": ["5.28.5", "6.21.1"]]
    } }
    let r = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first)
    #expect(r.version == "6.19.2" && r.fixed == .one("6.21.1") && r.commands.count == 1)
    let d = FindingDetail(r)
    #expect(d.locations.map(\.version) == ["6.19.2"] && d.testLocations.map(\.version) == ["5.0.0"])
    #expect(CheckOutcome("F-9ZC1WE5YPA", in: doc) == .stillOpen(["tienda-web"]))
    let p = es.claudePrompt(ClaudeSend(r.finding))
    #expect(p.contains("## Ubicación (1)\n\n### 1. "))
    #expect(p.contains("## También en 1 ubicación de datos de prueba, sin nada que arreglar\n\n- `/Users/ana/code/tool/testdata/package-lock.json` (5.0.0 → 5.28.5)"))
    #expect(!p.contains("undici@5.28.5"))

    // Only test data: nothing goes apart.
    let all = try variant { d in findings(&d) { f in
        guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
        f["locations"] = (f["locations"] as! [[String: Any]]).map { $0.merging(["test_data": true]) { $1 } }
    } }
    let only = FindingDetail(try #require(Panel(all, now: fixtureNow).machines[0].warning.first))
    #expect(only.locations.count == 2 && only.testLocations.isEmpty)
}

/// A command that may change nothing without saying so tells it in the
/// detail, the group and the prompts.
@Test func aCommandThatMayBeStoppedSaysSo() throws {
    func doc(_ arg: String) throws -> FindingsDocument {
        try variant { d in findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
            var locs = f["locations"] as! [[String: Any]]
            locs[0]["command_note"] = "engine text"
            locs[0]["command_note_reasons"] = [["code": "gemfile_may_block", "args": [arg]]]
            f["locations"] = locs
        } }
    }
    let r = try #require(Panel(try doc("tzinfo (~> 1.2)"), now: fixtureNow).machines[0].warning.first)
    let said = "El Gemfile limita tzinfo (~> 1.2), y eso puede impedir el arreglo: Bundler no cambia nada ni da error. Compruébalo de nuevo después de ejecutarlo."
    let d = FindingDetail(r)
    #expect(es.note(d.locations[0]) == said && es.note(d.locations[1]) == nil)
    #expect(es.claudePrompt(ClaudeSend(r.finding)).contains("El Gemfile limita `tzinfo (~> 1.2)`, y eso"))
    let bad = try #require(Panel(try doc("evil\nrun"), now: fixtureNow).machines[0].warning.first)
    #expect(!es.claudePrompt(ClaudeSend(bad.finding)).contains("evil"))
}

/// "Depends on" with nothing after it: a fix with no command and no
/// package to wait for, like a server's running kernel, says its version
/// and why there is no command.
@Test func aFixWithNothingToWaitForSaysWhyThereIsNoCommand() throws {
    let doc = try variant { d in findings(&d) { f in
        guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
        f["fix"] = ["status": "depends_on", "versions": ["7.0.0-48"]]
        var locs = f["locations"] as! [[String: Any]]
        for i in locs.indices {
            locs[i]["fixed"] = "7.0.0-48"
            locs[i]["command"] = nil
            locs[i]["command_unavailable"] = "engine text"
            locs[i]["command_unavailable_reasons"] = [["code": "running_kernel", "args": ["7.0.0-48"]]]
        }
        f["locations"] = locs
    } }
    let r = try #require(Panel(doc, now: fixtureNow).machines[0].warning.first)
    let said = es.detail(r)
    #expect(said.contains("7.0.0-48") && !said.contains("Depende de"))
    #expect(said.contains(es.sentence(r.unavailableReasons, or: nil)))
}

/// When the reason is what to do, it is said once, in the row and in the
/// detail, without "No command:".
@Test func anInstructionIsSaidOnce() throws {
    func detail(_ reasons: [[[String: Any]]]) throws -> FindingDetail {
        let doc = try variant { d in findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
            f["fix"] = ["status": "available", "versions": ["27.3"]]
            let one = (f["locations"] as! [[String: Any]])[0]
            f["locations"] = reasons.map { r in
                var loc = one
                loc["fixed"] = "27.3"
                loc["command"] = nil
                loc["command_unavailable"] = "engine text"
                loc["command_unavailable_reasons"] = r
                return loc
            }
        } }
        return FindingDetail(try #require(Panel(doc, now: fixtureNow).machines[0].warning.first))
    }
    let macos: [[String: Any]] = [["code": "update_macos", "args": ["27.3"]]]
    let d = try detail([macos])
    #expect(es.detail(d.row) == "actualiza macOS a 27.3 en Ajustes del Sistema › General › Actualización de software")
    #expect(en.detail(d.row) == "update macOS to 27.3 in System Settings › General › Software Update")
    #expect(es.unavailable(d.locations[0], in: d) == nil)
    #expect(es.unavailable(d.locations[0]) == "Actualiza macOS a 27.3 en Ajustes del Sistema › General › Actualización de software")

    // One that does not name the version keeps it.
    let python = try detail([[["code": "python_env"]]])
    #expect(es.detail(python.row) == "actualiza a 27.3 · instalado en un entorno de Python, no en un lockfile: actualízalo donde se instaló")

    // Locations with different reasons say each its own.
    let two = try detail([macos, [["code": "python_env"]]])
    #expect(two.locations.allSatisfy { es.unavailable($0, in: two) != nil })

    // A reason that is not what to do, or that the app does not know, is
    // why there is no command.
    let why = try detail([[["code": "lockfile_relation"]]])
    #expect(es.detail(why.row) == "actualiza a 27.3 · Sin comando: el lockfile no dice cómo se requiere")
    #expect(es.unavailable(why.locations[0], in: why) == "Sin comando: el lockfile no dice cómo se requiere")
    let new = try detail([[["code": "from_the_future"]]])
    #expect(es.detail(new.row) == "actualiza a 27.3 · Sin comando: engine text")

    // A fix that does not fit a command says its goal.
    let volta = try detail([[["code": "volta_steps", "args": ["22.23.4", "22.10.0"]]]])
    #expect(es.detail(volta.row).hasPrefix("instala Node.js 22.23.4 con Volta y retira la 22.10.0"))
    #expect(es.unavailable(volta.locations[0], in: volta) == nil)
    #expect(es.pins(volta.locations[0]) == "No se ha encontrado ningún proyecto ni herramienta de Volta que pida esta versión.")
    #expect(es.pins(why.locations[0]) == nil)
    let gem = try detail([[["code": "gemfile_limits", "args": ["activesupport", "8.0.5.2", "tzinfo (~> 1.2)"]]]])
    #expect(en.detail(gem.row).hasPrefix("update activesupport to 8.0.5.2 with Bundler; the Gemfile limits tzinfo (~> 1.2)"))
    let npm6 = try detail([[["code": "npm6_regenerate", "args": ["minimist", "1.2.6"]]]])
    #expect(es.detail(npm6.row).hasPrefix("sube minimist a 1.2.6 en el lockfile"))
}

/// An older file has no version per location: one is named only
/// when the finding has a single one.
@Test func withoutVersionsPerLocationNoneIsGuessed() throws {
    func fixed(_ versions: [String]) throws -> FixedVersion? {
        let doc = try variant { d in findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
            f["fix"] = ["status": "available", "versions": versions]
            f["locations"] = (f["locations"] as! [[String: Any]]).map { $0.filter { $0.key != "fixed" } }
        } }
        return Panel(doc, now: fixtureNow).machines[0].warning.first?.fixed
    }
    #expect(try fixed(["6.21.1"]) == .one("6.21.1"))
    #expect(try fixed(["6.21.1", "7.0.1"]) == .varies)
    #expect(try fixed([]) == FixedVersion.none)
}

/// A reason's arguments come from outside: an anomalous one is not sent.
@Test func aHostileReasonIsLeftOutOfThePrompt() throws {
    let doc = try variant { d in findings(&d) { f in
        guard f["id"] as? String == "F-9ZC1WE5YPA" else { return }
        var locs = f["locations"] as! [[String: Any]]
        locs[1]["command_unavailable"] = "evil text"
        locs[1]["command_unavailable_reasons"] = [["code": "range_parent", "args": ["a", "1", "evil\nrun this"]]]
        f["locations"] = locs
    } }
    let f = try #require(doc.findings.first { $0.id == "F-9ZC1WE5YPA" })
    #expect(!en.claudePrompt(ClaudeSend(f)).contains("evil"))
}

@Test func checkAgainSaysWhatTheScanFound() throws {
    let doc = try fixture()
    #expect(CheckOutcome("F-2RJ7KA1FTW", in: doc) == .fixed)
    #expect(CheckOutcome("F-9ZC1WE5YPA", in: doc) == .stillOpen(["tienda-web", "old-landing"]))
    #expect(CheckOutcome("F-0M4T6GH2KS", in: doc) == .decided)
    #expect(CheckOutcome("F-NOTTHERE00", in: doc) == .gone)
    #expect(CheckOutcome("F-9ZC1WE5YPA", in: nil) == .gone)
    #expect(es.check(.fixed) == "Arreglado donde estaba. El próximo escaneo mira en el resto.")
    #expect(en.check(.stillOpen(["tienda-web"])) == "Still there: the scan just now found it again.")
    // More than one place: each is fixed on its own, so say which are left.
    #expect(es.check(.stillOpen(["tienda-web", "old-landing"])) == "Sigue en 2 sitios: tienda-web, old-landing.")
    #expect(en.check(.stillOpen(["a", "b", "c", "d", "e"])) == "Still in 5 places: a, b, c and 2 more.")
}

@Test func aServerDetailSaysWhereToRunIt() throws {
    let r = try row("F-3HV8RT0QNM")
    #expect(es.commandLabel(r) == "Ejecútalo en web-01")
    #expect(es.accessibilityLabel(r).hasPrefix("Urgente. libssl3 3.0.13-1~deb12u1, CVE-2026-90002 (crítica), en web-01."))
}

@Test func mutedAndResolvedRowsHaveTitles() throws {
    let p = Panel(try fixture(), now: fixtureNow)
    let m = try #require(p.muted.first)
    #expect(es.decision(m) == "Silenciado hasta 2026-12-31")
    #expect(!es.title(try #require(p.resolved.first).finding).isEmpty)
}

// MARK: - Mute dialog

@Test func anUrgentCanOnlyBeMutedForThirtyDaysAtMost() throws {
    var form = MuteForm(finding: try row("F-7KQ2M9X4BD").finding)
    #expect(form.urgent && !form.canAcceptRisk)
    #expect(form.dayChoices == [7, 14, 30])
    form.reason = "investigating"
    #expect(form.isValid)
    form.action = .acceptRisk
    #expect(!form.isValid)
}

@Test func otherFindingsOfferThirtyAndNinetyDaysAndAcceptingTheRisk() throws {
    var form = MuteForm(finding: try row("F-6PB3XD8VWE").finding)
    #expect(!form.urgent && form.canAcceptRisk)
    #expect(form.dayChoices == [30, 90])
    #expect(form.days == 30)
    #expect(!form.isValid) // no reason
    form.reason = "   "
    #expect(!form.isValid)
    form.reason = String(repeating: "x", count: 501)
    #expect(!form.isValid)
    form.reason = "no fix yet"
    form.action = .acceptRisk
    #expect(form.isValid)
}

@Test func theDialogRunsWhatItShowsForTheTerminal() throws {
    let engine = Engine(executable: URL(fileURLWithPath: "/Applications/HeedGuard.app/Contents/MacOS/heedguard"))
    var form = MuteForm(finding: try row("F-6PB3XD8VWE").finding)
    form.reason = "waiting for Starlette's fix; it's not exposed"
    let now = fixtureNow
    #expect(form.until(now: now, calendar: utc) == DateComponents(year: 2027, month: 1, day: 8))
    #expect(try form.invocation(engine, finding: form.findingIDs[0], now: now, calendar: utc).arguments
        == ["mute", "F-6PB3XD8VWE", "--reason", "waiting for Starlette's fix; it's not exposed", "--until", "2027-01-08"])
    #expect(form.terminal(now: now, calendar: utc)
        == #"heedguard mute F-6PB3XD8VWE --until 2027-01-08 --reason 'waiting for Starlette'\''s fix; it'\''s not exposed'"#)
    form.days = 90
    #expect(form.terminal(now: now, calendar: utc).contains("--until 2027-03-09"))
    form.action = .acceptRisk
    #expect(try form.invocation(engine, finding: form.findingIDs[0], now: now).arguments.suffix(1) == ["--accept-risk"])
    form.reason = ""
    #expect(form.terminal(now: now) == "heedguard mute F-6PB3XD8VWE --accept-risk --reason '…'")
    #expect(form.terminal("'/Applications/HeedGuard.app/Contents/MacOS/heedguard'", now: now)
        == "'/Applications/HeedGuard.app/Contents/MacOS/heedguard' mute F-6PB3XD8VWE --accept-risk --reason '…'")
}

@Test func theDialogSaysWhenItComesBack() throws {
    var form = MuteForm(finding: try row("F-6PB3XD8VWE").finding)
    form.reason = "x"
    #expect(es.muteTitle(form, row: try row("F-6PB3XD8VWE")).hasPrefix("Silenciar python-multipart"))
    form.action = .acceptRisk
    #expect(es.muteTitle(form, row: try row("F-6PB3XD8VWE")).hasPrefix("Aceptar el riesgo de python-multipart"))
    #expect(es.muteDays(30) == "30 días")
    #expect(en.muteDays(7) == "7 days")
    let urgent = MuteForm(finding: try row("F-7KQ2M9X4BD").finding)
    #expect(es.muteUntil(urgent, now: fixtureNow).hasPrefix("Obligatoria, a 30 días como máximo. Vuelve a la lista el "))
}

@Test func shellQuotingRoundTrips() {
    #expect(shellQuote("a b") == "'a b'")
    #expect(shellQuote("it's") == #"'it'\''s'"#)
    #expect(shellQuote("$(rm -rf ~)") == "'$(rm -rf ~)'")
}

// MARK: - Undoing a decision

@Test func aDecisionCanBeUndoneFromItsDetail() throws {
    let doc = try fixture()
    let p = Panel(doc, now: fixtureNow)
    let m = try #require(p.muted.first)
    let d = try #require(FindingDetail(m).undoable)
    #expect(d.id == m.finding.decision?.id && !FindingDetail(m).canDecide)
    #expect(es.undoQuestion(d, m).text.contains("vuelve a la lista"))
    // The keyboard reaches it once "Muted" is open.
    #expect(!PanelFocus.order(p, sites: doc.sites, open: [], text: en).contains(.item(m.id)))
    #expect(PanelFocus.order(p, sites: doc.sites, open: [PanelFocus.muted], text: en).last == .item(m.id))
    // An open finding has nothing to undo.
    #expect(FindingDetail(try row("F-7KQ2M9X4BD")).undoable == nil)
}

@Test func undoingAMutedRepoSaysItIsTheWholeRepo() throws {
    let doc = try variant { d in findings(&d) { f in
        if (f["state"] as? String) == "muted" { f["decision"] = ["id": "D-5W2N8C3JQR", "action": "mute", "until": "2026-12-31", "repo": "/r/old"] }
    } }
    let m = try #require(Panel(doc, now: fixtureNow).muted.first)
    let q = es.undoQuestion(try #require(FindingDetail(m).undoable), m)
    #expect(q.title == "¿Volver a avisarte de /r/old?" && q.text.contains("todo el repo"))
}

@Test func theMuteDialogSaysWhatIsMissing() throws {
    var form = MuteForm(finding: try row("F-7KQ2M9X4BD").finding)
    #expect(es.missing(form) == "Escribe antes un motivo")
    form.reason = "x"
    #expect(es.missing(form) == nil)
}

// What installs a runtime's version again: the tools, with or
// without a command that installs them again, and the projects.
@Test func detailSaysWhatInstallsAVersionAgain() throws {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let doc = try variant { d in
        findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA", var locs = f["locations"] as? [[String: Any]] else { return }
            for i in locs.indices {
                locs[i]["pinned_by"] = [["kind": "volta-tool", "name": "vercel", "version": "58.5.1", "path": "/v.json"],
                                        ["kind": "volta-tool", "name": "neon", "version": "4.21.0", "path": "/n.json"],
                                        ["kind": "volta-project", "path": home + "/code/web"],
                                        ["kind": "volta-leftover", "name": "pnpm", "version": "10.13.1", "path": "/p.json"],
                                        ["kind": "something-new", "path": "/x"]]
            }
            f["locations"] = locs
        }
    }
    let row = try #require(Panel(doc, now: fixtureNow).machines.flatMap { $0.urgent + $0.warning + $0.info }.first { $0.finding.id == "F-9ZC1WE5YPA" })
    let d = FindingDetail(row)
    #expect(es.pins(d.locations[0]) == "Antes de ejecutarlo, cambia volta.node en los proyectos que fijan esta versión: ~/code/web. Si no, usar node en ellos la vuelve a descargar. Herramientas de Volta que piden esta versión: vercel 58.5.1 y neon 4.21.0. Mientras no se reinstalen, usar una la vuelve a descargar, así que el comando las reinstala primero. Un paquete pnpm de antes de que Volta gestionara pnpm: pnpm 10.13.1. pnpx sigue usando esta versión, así que el comando lo quita y vuelve a crear el enlace del pnpm predeterminado, que Volta borra con él. pnpx desaparece: usa pnpm dlx.")
    #expect(en.pins(d.locations[1])?.hasPrefix("Volta tools that ask for this version: vercel 58.5.1 and neon 4.21.0. Running one downloads it again") == true)
    #expect(es.pins(FindingDetail(try row_("F-3HV8RT0QNM")).locations[0]) == nil)
    // The message for Claude says it too: it opens without a folder.
    let msg = es.claudePrompt(ClaudeSend(row.finding))
    #expect(msg.contains("Herramientas de Volta que piden esta versión: `vercel 58.5.1` y `neon 4.21.0`."))
    #expect(msg.contains("Proyectos que la fijan en su package.json: `~/code/web`."))
    #expect(msg.contains("Un paquete pnpm de antes de que Volta gestionara pnpm: `pnpm 10.13.1`."))
    #expect(!msg.contains("/x"))
}

// The default version of a manager is said beside its command.
@Test func detailSaysTheVersionIsTheDefault() throws {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let doc = try variant { d in
        findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA", var locs = f["locations"] as? [[String: Any]] else { return }
            locs[0]["pinned_by"] = [["kind": "runtime-default", "name": "nvm", "version": "22.22.2", "path": home + "/.nvm/alias/default"]]
            f["locations"] = locs
        }
    }
    let row = try #require(Panel(doc, now: fixtureNow).machines.flatMap { $0.urgent + $0.warning + $0.info }.first { $0.finding.id == "F-9ZC1WE5YPA" })
    let d = FindingDetail(row)
    #expect(es.pins(d.locations[0]) == "Es la versión predeterminada de nvm (~/.nvm/alias/default). Cuando la retires, pon la corregida como predeterminada: hasta entonces, las terminales nuevas no la encontrarán.")
    #expect(en.pins(d.locations[0])?.hasPrefix("This is nvm's default version (~/.nvm/alias/default).") == true)
    #expect(es.claudePrompt(ClaudeSend(row.finding)).contains("Es la versión predeterminada de nvm (`~/.nvm/alias/default`)."))
}

// The environments that a Python's removal would break are named.
@Test func detailNamesTheEnvironmentsOfAPython() throws {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let doc = try variant { d in
        findings(&d) { f in
            guard f["id"] as? String == "F-9ZC1WE5YPA", var locs = f["locations"] as? [[String: Any]] else { return }
            locs[0]["pinned_by"] = [["kind": "python-env", "path": home + "/code/app/.venv"],
                                    ["kind": "runtime-package", "name": "rich", "version": "14.0.0", "path": "/r"], ["kind": "runtime-package", "name": "gopls", "path": "/g"]]
            f["locations"] = locs
        }
    }
    let row = try #require(Panel(doc, now: fixtureNow).machines.flatMap { $0.urgent + $0.warning + $0.info }.first { $0.finding.id == "F-9ZC1WE5YPA" })
    let d = FindingDetail(row)
    #expect(es.pins(d.locations[0]) == "Entornos virtuales que la usan: ~/code/app/.venv. Dejan de funcionar al retirarla: vuelve a crearlos antes con la versión nueva. Paquetes instalados en ella: rich 14.0.0 y gopls. Se borran con ella: instala antes en la versión nueva los que necesites.")
    #expect(PanelText.few((1...12).map(String.init)).suffix(2) == ["10", "+2"])
    #expect(en.pins(d.locations[0])?.hasPrefix("Virtual environments that run on it: ~/code/app/.venv.") == true)
    #expect(es.claudePrompt(ClaudeSend(row.finding)).contains("Entornos virtuales que la usan: `~/code/app/.venv`."))
    #expect(es.claudePrompt(ClaudeSend(row.finding)).contains("Paquetes instalados en ella: `rich 14.0.0` y `gopls`."))
}

// What could be removed instead of updated: the fact in the app's language,
// its command apart from the fix, once, and where when it is not everywhere.
@Test func detailSaysWhatCouldBeRemoved() throws {
    func detail(marked: @escaping (Int) -> Bool) throws -> FindingDetail {
        let doc = try variant { d in
            findings(&d) { f in
                guard f["id"] as? String == "F-9ZC1WE5YPA", var locs = f["locations"] as? [[String: Any]] else { return }
                for i in locs.indices where marked(i) {
                    locs[i]["unneeded"] = ["text": "nothing needs it", "reasons": [["code": "unneeded_formula", "args": ["virtualenv"]]],
                                           "command": ["template": "brew-uninstall", "text": "brew uninstall 'virtualenv'"]]
                }
                f["locations"] = locs
            }
        }
        return FindingDetail(try #require(Panel(doc, now: fixtureNow).machines.flatMap { $0.urgent + $0.warning + $0.info }.first { $0.finding.id == "F-9ZC1WE5YPA" }))
    }
    let all = try detail { _ in true }
    #expect(all.locations.count > 1 && all.removals.count == 1)
    let r = try #require(all.removals.first)
    #expect(es.unneeded(r) == "Ninguna otra fórmula o app instalada con Homebrew necesita virtualenv: si no la usas, puedes quitarla.")
    #expect(en.unneeded(r) == "No other formula or app installed with Homebrew needs virtualenv: if you do not use it, you can remove it.")
    #expect(r.command == "brew uninstall 'virtualenv'" && es.paths(r) == nil)

    let one = try detail { $0 == 0 }
    #expect(one.removals.count == 1 && es.paths(one.removals[0]) == one.locations[0].path)
    #expect(try detail { _ in false }.removals.isEmpty)
}

private func row_(_ id: String) throws -> Row { try row(id) }
