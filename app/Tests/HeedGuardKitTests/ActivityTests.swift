import Foundation
import Testing
@testable import HeedGuardKit

// The window "Activity", on the contract's
// example log.

private func runs() throws -> [ActivityRun] {
    let (lines, bad) = ActivityLog.parse(try contractFixture("activity-v1.jsonl"))
    #expect(bad == 0)
    return ActivityLog.group(lines)
}

@Test func runsAreGroupedNewestFirst() throws {
    let r = try runs()
    #expect(r.map(\.id) == ["R-20261209T100500Z", "R-20261209T100230Z", "R-20261209T093041Z", "R-20261209T091400Z", "R-20261209T082000Z"])
    #expect(r.map(\.kind) == [.settings, .decision, .scan, .advisories, .changes])
    // The identity line written a second later belongs to its scan.
    #expect(r[2].lines.contains { $0.type == "identity" })
}

@Test func eachRunReadsInOneLine() throws {
    let r = try runs()
    #expect(es.summary(r[3]) == "312 avisos nuevos · 309 no instalados · 1 versión no afectada · 2 te afectan")
    #expect(en.summary(r[3]) == "312 new advisories · 309 not installed · 1 version not affected · 2 affect you")
    #expect(es.summary(r[2]) == "2615 paquetes en 2 máquinas · 1 instalado, 0 actualizados, 0 eliminados · 1 error")
    #expect(es.kind(r[2]) == "Escaneo · 23 s")
    #expect(es.summary(r[1]) == "1 decisión")
    // Some paths read again: no machines, only what changed.
    #expect(es.summary(r[4]) == "1 instalado, 0 actualizados, 0 eliminados")
    #expect(es.summary(r[0]) == "1 ajuste cambiado")
}

@Test func sectionsComeInTheirOrderAndSayNone() throws {
    let r = try runs()
    #expect(es.sections(r[3]).map(\.title) == ["Avisos nuevos", "Descartes", "Te afectan", "Resoluciones", "Errores"])
    let discards = es.sections(r[3])[1].lines
    #expect(discards.contains("npm 290 · PyPI 19"))
    #expect(discards.contains("GHSA-qq11-rr22-ss33 afecta a lodash <4.17.21. Tienes 4.17.21: no te afecta."))
    #expect(es.sections(r[3]).last?.lines == ["Ninguno"])
    let scan = es.sections(r[2])
    #expect(scan[0].lines == ["Este Mac · 2203 paquetes", "web-01 · no se leyó entera (lectura parcial)", "1 instalado: npm colrs-term 2.1.4"])
    // The machine's own error says why; it is not counted twice.
    #expect(scan.last?.lines == ["web-01 · sshd_effective_config: requires root"])
    // Reading what changed is not a scan, and says so.
    #expect(r[2].kind == .scan && r[4].kind == .changes)
    #expect(es.kind(r[4]) == "Cambios" && en.kind(r[4]) == "Changes")
    #expect(es.sections(r[4])[0].lines == ["Solo se leyó lo que había cambiado", "1 instalado: npm left-pad 1.3.0"])
    #expect(es.sections(r[1])[0].lines == ["D-6CV3RM0XKP · silenciado · creada · F-9ZC1WE5YPA"])
    #expect(es.sections(r[0])[0].lines == ["Carpetas vigiladas"])
}

@Test func filtersKeepRunsWithFindingsOrErrors() throws {
    let r = try runs()
    #expect(r.filter(ActivityFilter.withFindings.keeps).map(\.id) == ["R-20261209T091400Z"])
    #expect(r.filter(ActivityFilter.withErrors.keeps).map(\.id) == ["R-20261209T093041Z"])
    #expect(r.filter(ActivityFilter.all.keeps).count == 5)
}

@Test func linesOfANewerVersionOrCutAreLeftOut() {
    let good = #"{"kind":"activity","schema_version":1,"at":"2026-12-09T10:05:00Z","run":"R-1","type":"config","key":"x"}"#
    let newer = #"{"kind":"activity","schema_version":2,"at":"2026-12-09T10:05:00Z","run":"R-2","type":"config"}"#
    let cut = #"{"kind":"activity","schema_ver"#
    let (lines, bad) = ActivityLog.parse(Data((good + "\n" + newer + "\n" + cut).utf8))
    #expect(lines.map(\.run) == ["R-1"])
    #expect(bad == 1)
}

@Test func readsTheDaysSinceAndCopiesAsText() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let paths = EnginePaths(support: dir)
    try FileManager.default.createDirectory(at: paths.activity, withIntermediateDirectories: true)
    try contractFixture("activity-v1.jsonl").write(to: paths.activity.appendingPathComponent("2026-12-09.jsonl"))
    try Data("{}\n".utf8).write(to: paths.activity.appendingPathComponent("2026-12-01.jsonl"))
    let log = ActivityLog.read(paths, since: parseTime("2026-12-09T00:00:00Z")!)
    #expect(log.runs.count == 5 && log.skipped == 0)
    let text = en.plainText(log.runs[3])
    #expect(text.contains("312 new advisories") && text.contains("\nDiscards\n  309 not installed"))
    #expect(ActivityLog.read(paths, since: parseTime("2026-12-10T00:00:00Z")!).runs.isEmpty)
}
