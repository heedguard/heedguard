import HeedGuardKit
import SwiftUI

/// "Add server…": an alias of ~/.ssh/config, typed
/// or picked from the list below the field, or user@server, and where ssh would connect for it, proxy included, before it is
/// added. Nothing is connected here: the next scan reads it.
struct AddServerView: View {
    @ObservedObject var model: AppModel
    let added: [String]
    /// Adds it and returns why the engine refused, or nil.
    let add: (String, Bool) async -> String?

    enum Lookup: Equatable {
        case none, looking, found(SSHHosts.Host), failed(String)
    }

    @Environment(\.dismiss) private var dismiss
    @State private var alias = ""
    @State private var suggested: [String] = []
    @State private var lookup = Lookup.none
    @State private var allowPrompts = false
    @State private var busy = false
    @State private var problem: String?

    private var trimmed: String { alias.trimmingCharacters(in: .whitespaces) }

    /// Only what was looked up is added, not what is being typed.
    private var host: SSHHosts.Host? {
        if case .found(let h) = lookup, h.alias == trimmed { return h }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("settings.add_server_title")).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            TextField(L("settings.server_alias"), text: $alias).font(.body.monospaced())
                .textFieldStyle(.roundedBorder).autocorrectionDisabled()
            Text(L("settings.server_alias_note")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !suggested.isEmpty { hosts }
            result
            if let p = problem { Text(p).font(.callout).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button(L("action.cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L("settings.server_add")) { submit() }.keyboardShortcut(.defaultAction)
                    .disabled(host == nil || busy)
            }
        }
        .padding(20)
        .frame(width: 440)
        .task { await suggest() }
        .task(id: trimmed) { await look() }
    }

    private static let rowHeight: CGFloat = 24

    /// The hosts of ~/.ssh/config not added yet; a click fills the field.
    private var hosts: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L("settings.server_choose")).font(.caption.weight(.medium))
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(suggested, id: \.self) { a in
                        Button { alias = a } label: {
                            Text(a).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                                .padding(.horizontal, 8)
                                .frame(maxWidth: .infinity, minHeight: Self.rowHeight, alignment: .leading)
                                .background(a == trimmed ? Color.accentColor.opacity(0.2) : .clear)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .pointingHand()
                        .accessibilityAddTraits(a == trimmed ? [.isSelected] : [])
                    }
                }
            }
            .frame(height: Self.rowHeight * min(CGFloat(suggested.count), 5.5))
            .background(RoundedRectangle(cornerRadius: 5).fill(Color.secondary.opacity(0.1)))
            .clipShape(RoundedRectangle(cornerRadius: 5))
        }
    }

    @ViewBuilder
    private var result: some View {
        switch lookup {
        case .none: EmptyView()
        case .looking: ProgressView().controlSize(.small)
        case .failed(let why): Text(why).font(.callout).fixedSize(horizontal: false, vertical: true)
        case .found(let h):
            Text(model.text.connects(h)).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            if h.asks {
                Text(L("settings.server_asks")).font(.callout).fixedSize(horizontal: false, vertical: true)
                Toggle(L("settings.server_allow_prompts"), isOn: $allowPrompts)
            }
        }
    }

    private func suggest() async {
        guard let engine = model.engine else { return }
        let r = await Runner.run(engine.sshHosts())
        guard r.ok, let d = try? SSHHosts.read(r.stdout) else { return }
        suggested = (d.aliases ?? []).filter { !added.contains($0) }
    }

    /// Asks the engine where the server connects, once typing pauses.
    private func look() async {
        let a = trimmed
        problem = nil
        allowPrompts = false
        lookup = .none
        guard !a.isEmpty, let engine = model.engine else { return }
        try? await Task.sleep(for: .milliseconds(400))
        guard !Task.isCancelled else { return }
        if added.contains(a) {
            lookup = .failed(L("settings.server_already"))
            return
        }
        guard let inv = try? engine.sshHost(a) else {
            lookup = .failed(L("settings.server_bad_alias"))
            return
        }
        lookup = .looking
        let r = await Runner.run(inv)
        guard !Task.isCancelled else { return }
        if !r.ok {
            lookup = .failed(L("settings.server_lookup_failed", r.message))
        } else if let h = (try? SSHHosts.read(r.stdout))?.host {
            lookup = .found(h)
        } else {
            lookup = .failed(L("settings.server_lookup_failed", r.message))
        }
        switch lookup {
        case .found(let h): model.announce(model.text.connects(h))
        case .failed(let why): model.announce(why)
        default: break
        }
    }

    private func submit() {
        guard let h = host else { return }
        busy = true
        Task {
            problem = await add(h.alias, h.asks && allowPrompts)
            busy = false
            if problem == nil { dismiss() }
        }
    }
}
