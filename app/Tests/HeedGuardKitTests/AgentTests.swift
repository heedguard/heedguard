import Foundation
import Testing
@testable import HeedGuardKit

private let known: Set<String> = [BundledAgent.plistName]
private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

@Test func reregistersAfterARecentUnregister() throws {
    let data = try ReregisterMarker(writtenAt: t0, agents: [BundledAgent.plistName]).encoded()
    #expect(ReregisterMarker.verdict(data, now: t0.addingTimeInterval(90), known: known)
        == .reregister([BundledAgent.plistName]))
}

@Test func staleMarkerIsAFreshInstall() throws {
    let data = try ReregisterMarker(writtenAt: t0, agents: [BundledAgent.plistName]).encoded()
    #expect(ReregisterMarker.verdict(data, now: t0.addingTimeInterval(601), known: known)
        == .stale(seconds: 601))
    // A clock that went back is not an upgrade either.
    #expect(ReregisterMarker.verdict(data, now: t0.addingTimeInterval(-5), known: known)
        == .stale(seconds: -5))
}

@Test func registersOnlyKnownAgentsOnce() throws {
    let data = try ReregisterMarker(writtenAt: t0, agents: [
        "../../evil.plist", BundledAgent.plistName, "dev.heedguard.engine.plist", BundledAgent.plistName,
    ]).encoded()
    #expect(ReregisterMarker.verdict(data, now: t0, known: known) == .reregister([BundledAgent.plistName]))
}

@Test(arguments: ["", "{}", "not json", #"{"written_at":"yesterday","agents":[]}"#])
func unreadableMarker(text: String) {
    #expect(ReregisterMarker.verdict(Data(text.utf8), now: t0, known: known) == .unreadable)
}

@Test func markerFormatIsStable() throws {
    let data = try ReregisterMarker(writtenAt: t0, agents: ["a.plist"]).encoded()
    #expect(String(decoding: data, as: UTF8.self)
        == #"{"agents":["a.plist"],"written_at":"2027-01-15T08:00:00Z"}"#)
}

@Test func registersAMissingAgentAtLaunch() {
    #expect(BundledAgent.atLaunch(welcomeDone: true, .missing) == .register)
    #expect(BundledAgent.atLaunch(welcomeDone: true, .enabled) == .nothing)
    // Turned off by the user: said, never turned on again.
    #expect(BundledAgent.atLaunch(welcomeDone: true, .waitsForApproval) == .askForApproval)
    // Before the welcome, which asks first.
    for s in [BundledAgent.Status.missing, .enabled, .waitsForApproval] {
        #expect(BundledAgent.atLaunch(welcomeDone: false, s) == .nothing)
    }
}
