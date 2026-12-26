import HeedGuardKit
import SwiftUI

/// The "Mute" dialog, inside the panel.
/// It runs `heedguard mute` and shows the same line for the terminal.
struct MuteView: View {
    @ObservedObject var model: AppModel
    let row: Row
    @Binding var page: PanelView.Page
    /// A reason is written and not sent: the panel keeps this page.
    @Binding var drafting: Bool
    @State private var form: MuteForm
    @State private var busy = false
    @State private var failure: String?
    @FocusState private var typing: Bool

    init(model: AppModel, row: Row, page: Binding<PanelView.Page>, drafting: Binding<Bool>) {
        self.model = model
        self.row = row
        _page = page
        _drafting = drafting
        _form = State(initialValue: MuteForm(finding: row.finding))
    }

    private var t: PanelText { model.text }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(t.muteTitle(form, row: row)).font(.headline).padding(14)
                .fixedSize(horizontal: false, vertical: true)
            Divider()
            FittedScroll(maxHeight: 480) {
                VStack(alignment: .leading, spacing: 12) {
                    choice(.mute, L("mute.action_mute"), L("mute.action_mute_help"))
                    choice(.acceptRisk, L("mute.action_accept"),
                           form.canAcceptRisk ? L("mute.action_accept_help") : L("mute.accept_unavailable"))
                        .disabled(!form.canAcceptRisk)

                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("mute.reason")).font(.caption.weight(.semibold))
                        // Drawn as a field: the panel's plain style looks
                        // disabled.
                        TextField(L("mute.reason_prompt"), text: $form.reason, axis: .vertical)
                            .textFieldStyle(.plain)
                            .lineLimit(2...4)
                            .focused($typing)
                            .padding(6)
                            .background(RoundedRectangle(cornerRadius: 5).fill(Color(nsColor: .textBackgroundColor)))
                            .overlay(RoundedRectangle(cornerRadius: 5)
                                .strokeBorder(typing ? Color.accentColor : Color(nsColor: .tertiaryLabelColor), lineWidth: typing ? 2 : 1))
                            .accessibilityLabel(L("mute.reason"))
                        Text(L("mute.reason_help")).font(.caption).foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("mute.review")).font(.caption.weight(.semibold))
                        if form.action == .mute {
                            Picker(L("mute.review"), selection: $form.days) {
                                ForEach(form.dayChoices, id: \.self) { Text(t.muteDays($0)).tag($0) }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            Text(t.muteUntil(form, now: model.now)).font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text(L("mute.accept_note")).font(.caption).foregroundStyle(.secondary)
                        }
                    }

                    if row.finding.kind == "malicious" { note(L("mute.malicious")) }
                    if form.urgent { note(L("mute.notification")) }
                    note(L("mute.still_affects"))

                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("mute.terminal")).font(.caption.weight(.semibold))
                        CommandBlock(model: model, command: form.terminal(model.terminalName, now: model.now), lines: 4)
                    }
                    if let f = failure {
                        Text(f).font(.callout).foregroundStyle(Color.urgent).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(14)
            }
            Divider()
            HStack {
                Button(L("action.cancel")) { page = .detail(row) }.keyboardShortcut(.cancelAction)
                Spacer()
                if let m = t.missing(form) {
                    Text(m).font(.caption).foregroundStyle(.secondary)
                }
                Button { submit() } label: {
                    BusyLabel(title: form.action == .mute ? L("mute.action_mute") : L("mute.action_accept"), busy: busy)
                }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!form.isValid || busy)
            }
            .padding(10)
        }
        .onAppear { DispatchQueue.main.async { typing = true } }
        .onChange(of: form.reason) { drafting = !$0.isEmpty }
    }

    private func choice(_ a: MuteForm.Action, _ title: String, _ help: String) -> some View {
        Button { form.action = a } label: {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: form.action == a ? "largecircle.fill.circle" : "circle").accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.callout.weight(.medium))
                    Text(help).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .pointingHand()
        .accessibilityAddTraits(form.action == a ? [.isSelected] : [])
    }

    private func note(_ s: String) -> some View {
        Text(s).font(.caption).fixedSize(horizontal: false, vertical: true)
    }

    private func submit() {
        busy = true
        failure = nil
        Task {
            let err = await model.decide(form)
            busy = false
            if let err { failure = err } else { page = .list }
        }
    }
}
