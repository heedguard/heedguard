/// The parts of the scan that ends the first run, in order, and how far it
/// is. It may be several engine runs: the agent's, or an
/// update and then a scan.
public struct FirstScan: Sendable, Equatable {
    public enum Part: Int, CaseIterable, Sendable { case advisories, packages, match }
    public enum State: Sendable { case pending, running, done }

    private var current: Part?

    public init() {}

    /// Takes in what the engine is doing now. It never goes back, and a
    /// match before the packages are read belongs to the update.
    public mutating func see(_ p: EngineProgress) {
        let part: Part
        switch p.phase {
        case "advisories": part = .advisories
        case "inventory", "servers": part = .packages
        case "match" where current == .packages: part = .match
        default: return
        }
        if part.rawValue > (current?.rawValue ?? -1) { current = part }
    }

    public func state(_ part: Part) -> State {
        guard let current else { return .pending }
        return part == current ? .running : part.rawValue < current.rawValue ? .done : .pending
    }
}
