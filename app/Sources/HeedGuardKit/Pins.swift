import Foundation

extension PanelText {
    /// The first ten, and how many more: a Python can have hundreds of
    /// packages.
    static func few(_ s: [String]) -> [String] {
        s.count > 11 ? Array(s.prefix(10)) + ["+\(s.count - 10)"] : s
    }

    /// What says that it could go instead of being updated: a fact.
    public func unneeded(_ r: FindingDetail.Removal) -> String {
        let s = sentence(r.unneeded.reasons, or: r.unneeded.text)
        return s.isEmpty ? "" : s.prefix(1).uppercased() + s.dropFirst() + "."
    }

    /// The places it is about, one per line; nil when it is all of them.
    public func paths(_ r: FindingDetail.Removal) -> String? {
        r.paths.isEmpty ? nil : Self.few(r.paths).joined(separator: "\n")
    }

    /// What installs a runtime's version again once it is removed:
    /// the Volta tools pinned to it, which its command installs again, and
    /// the projects whose package.json names it, which only the user can
    /// change. Of a Python, the virtual environments that stop working
    /// without it, and of any runtime the packages deleted with it. nil when
    /// nothing asks for it, unless its steps talk about what does.
    public func pins(_ loc: FindingDetail.Location) -> String? {
        let pins = loc.pinnedBy ?? []
        let tools = pins.filter { $0.kind == "volta-tool" }.compactMap { p -> String? in
            guard let name = p.name else { return nil }
            return p.version.map { "\(name) \($0)" } ?? name
        }
        let projects = pins.filter { $0.kind == "volta-project" }.map { tildePath($0.path) }
        let leftovers = pins.filter { $0.kind == "volta-leftover" }.compactMap { p -> String? in
            guard let name = p.name else { return nil }
            return p.version.map { "\(name) \($0)" } ?? name
        }
        var out: [String] = []
        // With a command, the projects go first: they must change before
        // it, or it does not last.
        if loc.command != nil, !projects.isEmpty { out.append(l("pins.projects_first", list(Self.few(projects)))) }
        if !tools.isEmpty {
            out.append(loc.command == nil ? l("pins.tools_manual", list(tools)) : l("pins.tools", list(tools)))
        }
        if loc.command == nil, !projects.isEmpty { out.append(l("pins.projects", list(Self.few(projects)))) }
        if !leftovers.isEmpty {
            out.append(loc.command == nil ? l("pins.leftover_manual", list(leftovers)) : l("pins.leftover", list(leftovers)))
        }
        let envs = pins.filter { $0.kind == "python-env" }.map { tildePath($0.path) }
        if !envs.isEmpty { out.append(l("pins.envs", list(envs))) }
        let packages = pins.filter { $0.kind == "runtime-package" }.compactMap { p -> String? in
            guard let name = p.name else { return nil }
            return p.version.map { "\(name) \($0)" } ?? name
        }
        if !packages.isEmpty { out.append(l("pins.packages", list(Self.few(packages)))) }
        // Whatever the location says of it, the manager goes on asking for
        // the version it has as default.
        for p in pins where p.kind == "runtime-default" {
            if let name = p.name { out.append(l("pins.default", name, tildePath(p.path))) }
        }
        // Its steps say to move what uses it: say so when there is nothing.
        if out.isEmpty, loc.command == nil, loc.unavailableReasons?.contains(where: { $0.code == "volta_steps" }) == true {
            return l("pins.none")
        }
        return out.isEmpty ? nil : out.joined(separator: " ")
    }
}
