import HeedGuardKit
import SwiftUI

/// The advisories asked about and their answers. The panel keeps it, so
/// that going to a finding's detail and back does not ask again.
@MainActor
final class AdvisoryLookup: ObservableObject {
    enum Outcome: Equatable { case waiting, answer(AdvisoryCheck), failed(String) }
    struct Entry: Identifiable, Equatable {
        let id: String
        var outcome: Outcome
    }

    @Published var text = ""
    @Published private(set) var entries: [Entry] = []
    @Published private(set) var busy = false
    /// What was wrong with the text itself.
    @Published private(set) var note: String?
    private var task: Task<Void, Never>?

    func ask(_ model: AppModel) {
        let found = AdvisoryCheck.ids(in: text)
        note = found.isEmpty ? L("check.no_ids") : found.count > AdvisoryCheck.idsMax ? L("check.too_many", AdvisoryCheck.idsMax) : nil
        entries = found.prefix(AdvisoryCheck.idsMax).map { Entry(id: $0, outcome: .waiting) }
        if let note { model.announce(note) }
        run(model, announce: true)
    }

    /// Asks again for what is on screen, keeping each answer until the new
    /// one arrives: after a scan or an update.
    func refresh(_ model: AppModel) { run(model, announce: false) }

    private func run(_ model: AppModel, announce: Bool) {
        task?.cancel()
        guard !entries.isEmpty else { busy = false; return }
        busy = true
        // One at a time: each run reads the advisories' copy.
        task = Task {
            for id in entries.map(\.id) {
                let before = entries.first { $0.id == id }?.outcome
                let o = await model.ask(id)
                guard !Task.isCancelled else { return }
                if let i = entries.firstIndex(where: { $0.id == id }) { entries[i].outcome = o }
                if announce || o != before {
                    switch o {
                    case .answer(let c): model.announce(model.text.answerAnnouncement(c))
                    case .failed(let why): model.announce(why)
                    case .waiting: break
                    }
                }
            }
            busy = false
        }
    }
}

/// "Check an advisory…": paste one or more IDs and get one answer
/// each. The engine answers from this Mac; nothing is sent anywhere.
struct CheckView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var lookup: AdvisoryLookup
    let open: (Row) -> Void
    let back: () -> Void
    @FocusState private var typing: Bool
    /// The findings to search, built again with each findings.json.
    @State private var index: SearchIndex?
    /// How many matches show: a few letters can match hundreds.
    @State private var shown = 30

    private var t: PanelText { model.text }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                BackButton(back: back)
                Spacer()
            }
            .padding(12)
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                Text(L("check.title")).font(.headline).accessibilityAddTraits(.isHeader)
                HStack(alignment: .top) {
                    TextField(L("check.field"), text: $lookup.text, axis: .vertical)
                        .lineLimit(1...4)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .focused($typing)
                        .onSubmit { if hasIDs { lookup.ask(model) } }
                    Button(L("check.ask")) { lookup.ask(model) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!hasIDs || model.engine == nil)
                }
                Text(lookup.note ?? L("check.help")).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let p = model.problem {
                    Text(p).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(14)
            let all = index?.find(lookup.text) ?? SearchResult()
            let found = all.without(answered)
            // With every match in the answers, there is nothing to add.
            let searching = !lookup.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && (found.count > 0 || all.count == 0)
            if !lookup.entries.isEmpty || searching {
                Divider()
                FittedScroll(maxHeight: 420) {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(lookup.entries) { e in
                            entry(e).padding(14)
                            Divider().padding(.horizontal, 14)
                        }
                        if searching { matches(found) }
                    }
                }
            }
        }
        .onAppear {
            buildIndex()
            DispatchQueue.main.async { typing = true }
        }
        .onChange(of: model.document?.generatedAt) { _ in
            buildIndex()
            lookup.refresh(model)
        }
        .onChange(of: lookup.text) { _ in shown = 30 }
    }

    private var hasIDs: Bool { !AdvisoryCheck.ids(in: lookup.text).isEmpty }

    /// How many findings an answer lists.
    private static let answerRows = 5

    /// The findings the answers to this text already show.
    private var answered: Set<String> {
        let asked = Set(AdvisoryCheck.ids(in: lookup.text).map { $0.uppercased() })
        return Set(lookup.entries.flatMap { e -> [String] in
            guard asked.contains(e.id.uppercased()), case .answer(let c) = e.outcome else { return [] }
            return c.rows.prefix(Self.answerRows).map(\.id)
        })
    }

    private func buildIndex() {
        index = SearchIndex(model.panel, sites: model.document?.sites ?? [], text: t)
    }

    /// The findings of the panel that match, as the text is typed.
    @ViewBuilder
    private func matches(_ found: SearchResult) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(found.count == 0 ? L("search.none") : L("search.matches", found.count))
                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                .accessibilityAddTraits(.isHeader)
            ForEach(found.open.prefix(shown)) { r in finding(r) }
            ForEach(found.resolved.prefix(Swift.max(0, shown - found.open.count))) { r in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    // The shield only for a verified fix.
                    Image(systemName: r.shield ? "checkmark.shield" : "minus.circle").accessibilityHidden(true)
                    TwoLines(title: t.title(r.finding), detail: t.resolution(r))
                }
                .accessibilityElement(children: .combine)
            }
            if found.count > shown {
                Button(L("search.more", found.count - shown)) { shown += 50 }
                    .buttonStyle(.link).pointingHand().font(.caption)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .onChange(of: found.count) { n in model.announce(n == 0 ? L("search.none") : L("search.matches", n)) }
    }

    private func entry(_ e: AdvisoryLookup.Entry) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(e.id).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                .accessibilityTextContentType(.sourceCode)
                .speechSpellsOutCharacters()
            switch e.outcome {
            case .waiting: Text(L("action.checking")).font(.callout).foregroundStyle(.secondary)
            case .failed(let why): Text(why).font(.callout).fixedSize(horizontal: false, vertical: true)
            case .answer(let c): answer(c)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private func answer(_ c: AdvisoryCheck) -> some View {
        let rows = c.rows
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            if c.answer.result == .affected {
                LevelGlyph(level: rows.first?.level ?? .warning)
            } else {
                Image(systemName: glyph(c.answer.result)).foregroundStyle(.secondary).accessibilityHidden(true)
            }
            Text(t.answer(c)).font(.callout.weight(.semibold))
        }
        let why = t.answerReason(c)
        if !why.isEmpty { Text(why).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
        // Text by others, already cleaned by the engine: plain, never markup.
        let about = t.cveLines(c)
        if !about.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(Array(about.enumerated()), id: \.offset) { _, s in
                    Text(verbatim: s).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        if c.answer.result == .unknown, let url = AdvisoryLink.url(for: c.id.uppercased()) {
            Link(L("cve.official"), destination: url).font(.callout).pointingHand()
        }
        // "It affects you" has the level's glyph: its rows do not repeat it.
        ForEach(rows.prefix(Self.answerRows)) { r in finding(r, glyph: c.answer.result != .affected) }
        if rows.count > Self.answerRows { Text(L("check.more", rows.count - Self.answerRows)).font(.caption).foregroundStyle(.secondary) }
        ForEach(model.panel.machines.filter { c.answer.reason == "not_read" && $0.readFailed && (c.answer.machines ?? []).contains($0.id) }) { g in
            if let s = t.machineStatus(g, now: model.now) {
                Text(g.name + " · " + s).font(.caption).fixedSize(horizontal: false, vertical: true)
            }
            ServerStep(model: model, group: g)
        }
        Text(t.answerDates(c, now: model.now)).font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        if let step = c.step(now: model.now) {
            Button { step == .update ? model.update { lookup.refresh(model) } : model.scan() } label: {
                BusyLabel(title: model.scanning == .idle || model.scanning == .writing
                            ? (step == .update ? L("check.update") : L("action.scan_now")) : model.busyTitle,
                          busy: model.scanning == .ours || model.scanning == .other)
            }
            .disabled(model.scanning != .idle || model.engine == nil)
        }
    }

    /// A finding of the answer: it opens its detail, with the command.
    private func finding(_ r: Row, glyph: Bool = true) -> some View {
        Button { open(r) } label: {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if glyph { LevelGlyph(level: r.level) }
                TwoLines(title: t.title(r), detail: r.finding.state == "open" ? t.detail(r) : t.decision(r))
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .pointingHand()
        .accessibilityLabel(t.accessibilityLabel(r))
        .accessibilityHint(L("action.view_detail"))
    }

    /// Shape says it, not colour; no shield, which is only for a verified
    /// fix.
    private func glyph(_ r: AdvisoryCheck.Result) -> String {
        switch r {
        case .notAffected: "checkmark.circle"
        case .muted: "bell.slash"
        default: "questionmark.circle"
        }
    }
}
