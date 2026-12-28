import Foundation

/// What a finding means and why it has its level. The sentences are
/// ours, from the String Catalog, picked by the finding's kind and level
/// reasons. Nothing of the advisory's own text is shown.
extension PanelText {
    /// Every reason of `level_reasons` (docs/file-formats.md), gravest
    /// first: the order of the sentences. Each has its "explain." key.
    static let explainedReasons = [
        "malicious", "withdrawn_release", "kev", "exposed", "critical", "high", "unscored",
        "eol", "posture", "install_script", "outdated", "recent", "lowered_development", "test_data",
    ]

    /// One sentence or two per reason, then what to do while there is no
    /// simple fix. Nil for a finding that is no longer there, and when
    /// nothing is known of it: a reason newer than the app is left out.
    public func explanation(_ f: FindingsDocument.Finding) -> String? {
        guard f.state != "resolved", f.state != "withdrawn" else { return nil }
        // A script says more than being recent, and why both matter.
        let reasons = Self.explainedReasons.filter {
            f.levelReasons.contains($0) && !($0 == "recent" && f.levelReasons.contains("install_script"))
        }
        var parts = reasons.map { reason in
            guard reason == "malicious" else { return l("explain.\(reason)") }
            let unnamed = f.locations.first { $0.namedVersions?.isEmpty == false }
            // What the disk says of its copies goes last.
            let copies = f.mayHaveRunOnInstall ? " " + l("explain.malicious_script")
                : f.onlyInLockfiles ? " " + l("explain.malicious_absent") : ""
            // Said instead when no place has a listed version.
            if let u = unnamed, !f.past, f.locations.allSatisfy({ $0.namedVersions?.isEmpty == false }) {
                return l("explain.malicious_unnamed", namedVersions(u), u.version ?? "") + copies
            }
            let also = unnamed.map { " " + l("explain.malicious_also_unnamed", namedVersions($0), $0.version ?? "") } ?? ""
            return maliciousText(f) + also + copies
        }
        // What to do with a malicious package is said above.
        if f.kind == "advisory" {
            let kev = f.levelReasons.contains("kev")
            switch f.fix?.status {
            case "none_published": parts.append(kev ? l("explain.no_fix_kev") : l("explain.no_fix"))
            case "depends_on" where f.fix?.blocked == true: parts.append(kev ? l("explain.depends_on_kev") : l("explain.depends_on"))
            case "available" where f.levelReasons.allSatisfy { $0 == "test_data" }:
                // No reason of its own: moderate or low.
                parts.insert(l("explain.moderate"), at: 0)
            default: break
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    private func maliciousText(_ f: FindingsDocument.Finding) -> String {
        if f.past { return l("explain.malicious_past") }
        // A hijacked release with a clean one above it.
        return f.fix?.versions?.isEmpty == false ? l("explain.malicious_update") : l("explain.malicious")
    }

    /// The versions a malware report lists: "4.0.1, 4.0.2 (+3)".
    func namedVersions(_ p: FindingsDocument.Location) -> String {
        (p.namedVersions ?? []).joined(separator: ", ") + ((p.moreNamed ?? 0) > 0 ? " (+\(p.moreNamed ?? 0))" : "")
    }
}
