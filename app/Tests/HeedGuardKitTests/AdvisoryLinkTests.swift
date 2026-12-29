import Foundation
import Testing
@testable import HeedGuardKit

@Suite struct AdvisoryLinkTests {
    @Test func officialPages() {
        #expect(AdvisoryLink.url(for: "CVE-2026-111497")?.absoluteString == "https://www.cve.org/CVERecord?id=CVE-2026-111497")
        #expect(AdvisoryLink.url(for: "GHSA-9x64-5r7x-2q53")?.absoluteString == "https://github.com/advisories/GHSA-9x64-5r7x-2q53")
        #expect(AdvisoryLink.url(for: "MAL-2025-20690")?.absoluteString == "https://osv.dev/vulnerability/MAL-2025-20690")
        #expect(AdvisoryLink.url(for: "ALSA-2023:7344")?.absoluteString == "https://osv.dev/vulnerability/ALSA-2023:7344")
        #expect(AdvisoryLink.url(for: "USN-6587-1") != nil)
    }

    /// The page the app links to is in this repository.
    @Test func limitsPage() {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let path = AdvisoryLink.limits.path.replacingOccurrences(of: "/heedguard/heedguard/blob/main/", with: "")
        #expect(FileManager.default.fileExists(atPath: repo.appendingPathComponent(path).path), "\(path)")
    }

    /// Untrusted data never becomes a URL that is not the template's.
    @Test func noPageForAnythingElse() {
        for id in ["NSWG-CORE-204", "MAL-VSM-a.b", "CVE-2026-1", "cve-2026-111497",
                   "CVE-2026-111497/../x", "CVE-2026-111497?x=1", "GHSA-aaaa-bbbb-cccc",
                   "GHSA-9x64-5r7x-2q53\n", "javascript:alert(1)", ""] {
            #expect(AdvisoryLink.url(for: id) == nil, "\(id)")
        }
    }
}
