import Foundation
import Testing
@testable import HeedGuardKit

private func reason(_ code: String, _ args: [String] = []) -> FindingsDocument.Reason { .init(code: code, args: args) }

@Test func everyCodeOfTheEngineIsSaidInBothLanguages() {
    let codes = reasonCodes()
    #expect(codes.count > 100)
    for (code, n) in codes {
        let args = (0..<n).map { "<\($0)>" }
        for t in [en, es] {
            let s = t.sentence([reason(code, args)], or: "engine text")
            #expect(s != "engine text" && !s.contains("%"), "\(code): \(s)")
        }
        // Both languages use the same arguments.
        #expect(args.filter { en.sentence([reason(code, args)], or: nil).contains($0) } ==
                args.filter { es.sentence([reason(code, args)], or: nil).contains($0) }, "\(code)")
    }
}

@Test func aCodeTheAppDoesNotKnowKeepsTheEngineText() {
    #expect(es.sentence([reason("from_the_future")], or: "engine text") == "engine text")
    #expect(es.sentence([reason("no_fix"), reason("from_the_future")], or: "engine text") == "engine text")
    #expect(es.sentence([reason("range_parent", ["tar"])], or: "engine text") == "engine text")
    #expect(es.sentence(nil, or: "engine text") == "engine text")
    #expect(es.sentence([], or: nil) == "")
}

@Test func argumentsAreNeverAFormat() {
    #expect(es.sentence([reason("range_parent", ["%2$@", "%s%n", "x"])], or: nil)
            == "%2$@ %s%n no cabe en el rango que declara x: hay que actualizar antes ese paquete")
}

@Test func aPostureRuleSaysWhatToChangeAndWhatFailed() {
    let loc = FindingDetail.Location(id: 0, path: nil, version: nil, package: nil, latest: nil, command: nil,
                                     commandUnavailable: "engine text", unavailableReasons: [reason("fix_c2"), reason("c2_off")])
    #expect(es.unavailable(loc) == "Activa el firewall en Ajustes del Sistema › Red › Firewall (el firewall está desactivado)")
    #expect(en.unavailable(loc) == "Turn on the firewall in System Settings › Network › Firewall (the firewall is off)")
}

private func posture(_ reasons: [FindingsDocument.Reason]) -> FindingDetail.Location {
    .init(id: 0, path: nil, version: nil, package: nil, latest: nil, command: nil,
          commandUnavailable: "engine text", unavailableReasons: reasons)
}

@Test func aPostureFixThatIsACommandIsCopiedAndWhatFailedIsApart() {
    let s1 = posture([reason("fix_s1_apt"), reason("s1_not_installed")])
    let run = "sudo apt-get install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
    for t in [en, es] { #expect(t.command(s1) == run) }
    #expect(en.unavailable(s1) == "unattended-upgrades is not installed")
    let s4 = posture([reason("fix_s4_ufw"), reason("s4_none")])
    #expect(en.command(s4) == "sudo ufw allow OpenSSH && sudo ufw enable")
    #expect(en.unavailable(s4)?.hasPrefix("No firewall is active") == true)
    // An instruction is not something to run.
    #expect(en.command(posture([reason("fix_s5"), reason("s5_open", ["Redis", "6379"])])) == nil)
}

/// What starts with something to type keeps its first letter.
@Test func noFixChangesTheCaseOfACommandOrASetting() {
    for (code, n) in reasonCodes() where code.hasPrefix("fix_") && code != "fix_not_comparable" {
        let r = reason(code, (0..<n).map { "<\($0)>" })
        for t in [en, es] {
            let raw = t.sentence([r], or: nil), loc = posture([r])
            let shown = t.command(loc) ?? t.unavailable(loc) ?? ""
            #expect(shown.dropFirst() == raw.dropFirst(), "\(code)")
            let word = raw.prefix { $0 != " " }
            if word == "sudo" || word.contains(".") || word.dropFirst().contains(where: \.isUppercase) {
                #expect(shown == raw, "\(code): \(shown)")
            }
            // Every text that is only commands is offered to copy.
            if raw.hasPrefix("sudo "), !raw.contains(", ") { #expect(t.command(loc) == raw, "\(code)") }
        }
    }
}

/// The codes that say what to do are the engine's, and those that say the
/// version have it as an argument.
@Test func everyInstructionIsACodeOfTheEngine() {
    let codes = reasonCodes()
    for (code, saysVersion) in PanelText.instructions {
        #expect(codes[code] != nil, "\(code)")
        if saysVersion { #expect((codes[code] ?? 0) > 0, "\(code)") }
    }
}

@Test func notVerifiableAndResolvedAreSaidToo() throws {
    let nv = FindingsDocument.NotVerifiable(machine: "local", check: "mcp:unpinned", reason: "unpinned", detail: "3 MCP servers",
                                            detailReasons: [reason("count_mcp", ["3"])])
    #expect(es.notVerifiable(nv).title == "mcp:unpinned · servidores MCP: 3")
    #expect(es.sentence([reason("upgraded_in", ["1.0", "1.1", "/x"]), reason("and_more", ["2"])], or: nil) == "1.0 → 1.1 en /x; y 2 más")
}
