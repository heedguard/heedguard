import Foundation
import Testing
@testable import HeedGuardKit

/// Contract fixtures shared with the engine's Go tests (testdata/contract/).
func contractFixture(_ name: String) throws -> Data {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
    return try Data(contentsOf: root.appendingPathComponent("testdata/contract/\(name)"))
}

@Test(arguments: [
    ("findings-v1.json", DocumentKind.findings), ("decisions-v1.json", .decisions),
    ("config-v1.json", .config), ("config-v2.json", .config), ("progress-v1.json", .progress), ("state-v1.json", .state), ("inventory-v1.json", .inventory),
    ("ssh_hosts-v1.json", .sshHosts), ("check-v1.json", .check), ("check_not_affected-v1.json", .check),
])
func acceptsEveryExample(file: String, kind: DocumentKind) throws {
    #expect(try checkSchema(contractFixture(file), kind: kind).schemaVersion == (file.hasSuffix("-v2.json") ? 2 : 1))
}

@Test func acceptsEveryActivityLine() throws {
    let lines = try contractFixture("activity-v1.jsonl").split(separator: UInt8(ascii: "\n"))
    #expect(!lines.isEmpty)
    for line in lines {
        _ = try checkSchema(Data(line), kind: .activity)
    }
}

@Test func refusesNewerVersion() {
    #expect(throws: SchemaError.unsupported(kind: .findings, found: 99, supported: 1...1)) {
        try checkSchema(Data(#"{"kind": "findings", "schema_version": 99}"#.utf8), kind: .findings)
    }
}

@Test func refusesAnotherKind() throws {
    #expect(throws: SchemaError.wrongKind(expected: .findings, found: "decisions")) {
        try checkSchema(contractFixture("decisions-v1.json"), kind: .findings)
    }
}

@Test func readsTheSummaryTheEngineComputed() throws {
    let summary = try readFindingsSummary(contractFixture("findings-v1.json"))
    #expect(summary.verdict == .urgent)
    #expect(summary.counts.urgent == 2)
    #expect(summary.counts.notVerifiable == 2)
}
