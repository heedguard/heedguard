import Foundation
import Testing
@testable import HeedGuardKit

// Servers in Settings and in the panel.

private let repoRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

private func panel(status: String = "unreachable", kind: String?, error: String = "engine text") throws -> Panel {
    var d = try #require(JSONSerialization.jsonObject(with: contractFixture("findings-v1.json")) as? [String: Any])
    var scan = d["scan"] as! [String: Any]
    var machines = scan["machines"] as! [[String: Any]]
    machines[1]["status"] = status
    machines[1]["error"] = error
    machines[1]["error_code"] = kind
    scan["machines"] = machines
    d["scan"] = scan
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    let paths = EnginePaths(support: dir)
    try JSONSerialization.data(withJSONObject: d).write(to: paths.findings)
    return Panel(try paths.readFindings(), now: Date())
}

/// The engine's own list: a kind added there without a text here fails.
@Test func everyServerErrorOfTheEngineHasItsText() throws {
    let go = try String(contentsOf: repoRoot.appendingPathComponent("internal/remote/remote.go"), encoding: .utf8)
    let kinds = Set(go.matches(of: /\bKind\s*=\s*"([a-z_]+)"/).map { String($0.1) })
    #expect(kinds.count >= 11)
    #expect(kinds.union(["prompts", "partial_read"]) == Set(ServerError.allCases.map(\.rawValue)))
    for k in ServerError.allCases where k != .other {
        let g = try #require(try panel(kind: k.rawValue).machines.first { $0.id == "web-01" })
        for t in [en, es] {
            let s = t.serverError(g)
            #expect(s != "engine text" && !s.contains("server.error"), "\(k): \(s)")
        }
    }
}

@Test func aServerErrorWithoutAKnownKindKeepsTheEngineText() throws {
    for k in ["other", "from_a_newer_engine", nil] {
        let g = try #require(try panel(kind: k).machines.first { $0.id == "web-01" })
        #expect(es.serverError(g) == "engine text" && g.errorCommand == nil)
    }
}

@Test func theStepOfAServerErrorHasItsCommand() throws {
    func command(_ k: String, status: String = "unreachable") throws -> String? {
        try panel(status: status, kind: k).machines.first { $0.id == "web-01" }?.errorCommand
    }
    #expect(try command("host_key_unknown") == "ssh web-01")
    #expect(try command("key_rejected") == "ssh web-01")
    #expect(try command("agent_empty") == "ssh-add --apple-use-keychain")
    // Not before asking whoever runs it.
    #expect(try command("host_key_changed") == nil)
    #expect(try command("unreachable") == nil)
    #expect(try command("key_rejected", status: "ok") == nil)
    #expect(ServerError.keyRejected.command(alias: "web; rm -rf ~") == nil)
    #expect(ServerError.hostKeyUnknown.command(alias: "-oProxyCommand=x") == nil)
}

@Test func aServerJustAddedSaysItIsNotReadYet() throws {
    let p = try panel(kind: "host_key_unknown")
    #expect(es.serverLine("db-01", in: p, now: Date()) == "Aún sin leer: lo leerá el próximo escaneo.")
    #expect(es.serverLine("web-01", in: p, now: Date()).contains("No se pudo leer: no está entre los servidores que conoces"))
}

@Test func saysWhereAServerConnects() throws {
    let d = try SSHHosts.read(String(decoding: contractFixture("ssh_hosts-v1.json"), as: UTF8.self))
    #expect(d.aliases == ["backup-01", "db-01", "staging-02", "web-01"])
    let h = try #require(d.host)
    #expect(h.asks)
    #expect(en.connects(h) == "Connects to inventario@10.0.0.7:2222 through ProxyJump bastion, from your SSH configuration.")
    let plain = try #require(try SSHHosts.read(#"{"kind":"ssh_hosts","schema_version":1,"host":{"alias":"web","host_name":"web.example.org","port":"22"}}"#).host)
    #expect(!plain.asks)
    #expect(es.connects(plain) == "Se conecta a web.example.org.")
    func host(_ json: String) throws -> SSHHosts.Host {
        try #require(try SSHHosts.read(#"{"kind":"ssh_hosts","schema_version":1,"host":\#(json)}"#).host)
    }
    // A plain name may be a mistyped alias; user@server is not one.
    #expect(es.connects(try host(#"{"alias":"wbe","host_name":"wbe","user":"ana","not_configured":true}"#))
            == "Se conecta a ana@wbe. wbe no está en ~/.ssh/config, así que se toma como el nombre del propio servidor.")
    #expect(en.connects(try host(#"{"alias":"ana@[2001:db8::1]:222","host_name":"2001:db8::1","user":"ana","port":"222","not_configured":true}"#))
            == "Connects to ana@[2001:db8::1]:222.")
    #expect(try SSHHosts.read(#"{"kind":"ssh_hosts","schema_version":1}"#).host == nil)
    #expect(throws: (any Error).self) { try SSHHosts.read(#"{"kind":"config","schema_version":1}"#) }
}

@Test func serverInvocations() throws {
    let engine = Engine(executable: URL(fileURLWithPath: "/x/heedguard"))
    #expect(engine.sshHosts().arguments == ["config", "ssh-hosts", "--json"])
    #expect(try engine.sshHost("web-01").arguments == ["config", "ssh-hosts", "web-01", "--json"])
    #expect(throws: InvocationError.badAlias("-G")) { try engine.sshHost("-G") }
    #expect(try engine.sshHost("ana@web:22").arguments == ["config", "ssh-hosts", "ana@web:22", "--json"])
}

/// The same forms as the engine's ParseDestination.
@Test func theCommandThatConnectsToAServer() {
    for (server, command) in [
        "web-01": "ssh web-01", "ana@web.example.org": "ssh ana@web.example.org", "ana@web:2222": "ssh -p 2222 ana@web",
        "[2001:db8::1]": "ssh 2001:db8::1", "ana@[2001:db8::1]:222": "ssh -p 222 ana@2001:db8::1",
    ] {
        #expect(Engine.sshCommand(server) == command)
    }
    for bad in ["", "-G", "@web", "ana@", "-l@web", "ana@-oProxyCommand=x", "ana@web@x", "web;rm", "a b", "web\n", "web:", "web:0",
                "web:65536", "web:022", "2001:db8::1", "[web]", "[203.0.113.7]", "ssh://ana@web"] {
        #expect(Engine.sshCommand(bad) == nil, "\(bad)")
    }
}
