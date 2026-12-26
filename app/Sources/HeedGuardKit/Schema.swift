import Foundation

/// The kinds of engine document (docs/file-formats.md).
public enum DocumentKind: String, Decodable, Sendable, CaseIterable {
    case findings, decisions, config, state, activity, inventory, progress, check
    case sshHosts = "ssh_hosts"
}

/// The header every engine document and activity log line starts with.
/// The app refuses a kind or version it does not understand,
/// with a clear message, instead of guessing.
public struct SchemaHeader: Decodable, Equatable, Sendable {
    public let kind: String
    public let schemaVersion: Int

    enum CodingKeys: String, CodingKey {
        case kind
        case schemaVersion = "schema_version"
    }
}

public enum SchemaError: Error, Equatable {
    case wrongKind(expected: DocumentKind, found: String)
    case unsupported(kind: DocumentKind, found: Int, supported: ClosedRange<Int>)
}

/// Versions of each kind this build can read.
public let supportedSchemaVersions: [DocumentKind: ClosedRange<Int>] = [
    .findings: 1...1, .decisions: 1...1, .config: 1...2,
    .state: 1...1, .activity: 1...1, .inventory: 1...1, .progress: 1...1,
    .sshHosts: 1...1, .check: 1...1,
]

/// Reads the header of an engine document and checks it is the expected kind
/// in a version this build supports.
public func checkSchema(_ data: Data, kind: DocumentKind) throws -> SchemaHeader {
    let header = try JSONDecoder().decode(SchemaHeader.self, from: data)
    guard header.kind == kind.rawValue else {
        throw SchemaError.wrongKind(expected: kind, found: header.kind)
    }
    let supported = supportedSchemaVersions[kind] ?? 1...1
    guard supported.contains(header.schemaVersion) else {
        throw SchemaError.unsupported(kind: kind, found: header.schemaVersion, supported: supported)
    }
    return header
}

/// The part of findings.json the menu bar icon needs. The engine computes the
/// verdict (docs/file-formats.md); the app does not repeat the rules.
public struct FindingsSummary: Decodable, Equatable, Sendable {
    public struct Counts: Decodable, Equatable, Sendable {
        public let urgent, warning, info, notVerifiable, muted, accepted, resolved: Int
        enum CodingKeys: String, CodingKey {
            case urgent, warning, info, muted, accepted, resolved
            case notVerifiable = "not_verifiable"
        }
    }
    public enum Verdict: String, Decodable, Sendable { case urgent, warning, clear }

    public let verdict: Verdict
    public let packages: Int
    public let counts: Counts
}

/// Checks the header of findings.json and decodes its summary.
public func readFindingsSummary(_ data: Data) throws -> FindingsSummary {
    _ = try checkSchema(data, kind: .findings)
    struct Document: Decodable { let summary: FindingsSummary }
    return try JSONDecoder().decode(Document.self, from: data).summary
}
