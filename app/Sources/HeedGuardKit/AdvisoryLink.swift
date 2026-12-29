import Foundation

/// The official page of an advisory, built from a fixed template per kind
/// of identifier. The identifier comes from the advisory data,
/// which is untrusted: it must match its kind's exact shape, and the
/// URL never carries anything else. Kinds without an official page, or
/// identifiers HeedGuard makes up (MAL-VSM-…), get none.
public enum AdvisoryLink {
    /// What HeedGuard does not detect, from the "…" menu.
    public static let limits = URL(string: "https://github.com/heedguard/heedguard/blob/main/docs/limits.md")!

    private static let rules: [(pattern: String, url: @Sendable (String) -> String)] = [
        (#"^CVE-[0-9]{4}-[0-9]{4,7}$"#, { "https://www.cve.org/CVERecord?id=\($0)" }),
        (#"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$"#, { "https://github.com/advisories/\($0)" }),
        (#"^(PYSEC|GO|RUSTSEC|MAL)-[0-9]{4}-[0-9]{1,7}$"#, { "https://osv.dev/vulnerability/\($0)" }),
        (#"^(DSA|DLA)-[0-9]{1,5}-[0-9]{1,3}$"#, { "https://osv.dev/vulnerability/\($0)" }),
        (#"^USN-[0-9]{1,5}-[0-9]{1,3}$"#, { "https://osv.dev/vulnerability/\($0)" }),
        (#"^(ALSA|RLSA)-[0-9]{4}:[0-9]{1,6}$"#, { "https://osv.dev/vulnerability/\($0)" }),
    ]

    public static func url(for id: String) -> URL? {
        guard id.utf8.count <= 40 else { return nil }
        for r in rules where id.range(of: r.pattern, options: .regularExpression) != nil {
            return URL(string: r.url(id))
        }
        return nil
    }
}
