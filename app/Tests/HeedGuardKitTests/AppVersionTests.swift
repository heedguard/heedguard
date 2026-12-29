import Testing
@testable import HeedGuardKit

@Test func versionKeepsTheBetaSuffix() {
    #expect(AppVersion.full(["HeedGuardVersion": "0.2.0-beta.5", "CFBundleShortVersionString": "0.2.0"]) == "0.2.0-beta.5")
}

@Test func versionFallsBackToTheShortOne() {
    #expect(AppVersion.full(["CFBundleShortVersionString": "0.2.0"]) == "0.2.0")
    #expect(AppVersion.full(["HeedGuardVersion": "", "CFBundleShortVersionString": "0.2.0"]) == "0.2.0")
}

@Test func noVersionOutsideABundle() {
    #expect(AppVersion.full(nil) == nil)
    #expect(AppVersion.full([:]) == nil)
}
