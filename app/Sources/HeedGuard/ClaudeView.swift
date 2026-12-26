import AppKit
import HeedGuardKit
import Security
import SwiftUI

/// Who opens the link: the app the system would hand
/// `claude://` to, only if Anthropic signed it.
enum ClaudeHandler {
    /// The app that would open the link, if any.
    static var app: URL? {
        guard let probe = URL(string: "claude://") else { return nil }
        return NSWorkspace.shared.urlForApplication(toOpen: probe)
    }

    /// About 100 ms: run it off the main thread.
    static func trusted() -> Bool {
        guard let app else { return false }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code else { return false }
        var req: SecRequirement?
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(ClaudeSend.teamID)\""
        guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), req) == errSecSuccess
    }
}

/// "Send to Claude", inside the panel: the message as it will
/// be sent, then the link. The message is left written in Claude, not
/// sent, and the folder is picked there.
struct ClaudeView: View {
    @ObservedObject var model: AppModel
    /// Where it was opened from, and goes back to.
    let back: PanelView.Page
    @Binding var page: PanelView.Page
    @State private var send: ClaudeSubject
    @State private var busy = false
    @State private var note: String?

    init(model: AppModel, subject: ClaudeSubject, back: PanelView.Page, page: Binding<PanelView.Page>) {
        self.model = model
        self.back = back
        _page = page
        _send = State(initialValue: subject)
    }

    private var t: PanelText { model.text }
    private var link: ClaudeLink { t.claudeLink(send) }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(L("claude.title")).font(.headline).padding(14)
            Divider()
            FittedScroll(maxHeight: 480) {
                VStack(alignment: .leading, spacing: 12) {
                    Text(L("claude.opens_desktop"))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("claude.message")).font(.caption.weight(.semibold))
                        Text(link.text)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 6).fill(Color.secondary.opacity(0.08)))
                        if let cut = t.claudeCut(send, link) {
                            Text(cut).font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Text(L("claude.not_sent")).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let n = note {
                        Text(n).font(.callout).fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(14)
            }
            Divider()
            HStack {
                Button(L("action.cancel")) { page = back }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(L("claude.copy_prompt")) { copyPrompt(model: model, send: send) }
                Button { open() } label: { BusyLabel(title: L("claude.open"), busy: busy) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(busy)
            }
            .padding(10)
        }
    }

    /// Opens the link with the system's API, never a shell; if no app
    /// signed by Anthropic opens it, the message goes to the clipboard.
    private func open() {
        busy = true
        let text = link.text
        Task {
            let ok = await Task.detached { ClaudeHandler.trusted() }.value
            busy = false
            if ok, let url = ClaudeSend.url(message: text), NSWorkspace.shared.open(url) {
                model.logSent(send.findings, to: "desktop")
                page = back
            } else {
                model.copy(text)
                model.logSent(send.findings, to: "clipboard")
                note = L("claude.copied_instead")
            }
        }
    }
}

/// "Copy prompt": the whole message, every location with its command. It
/// works without Claude Code, and is the only action for a malicious
/// package.
@MainActor
func copyPrompt(model: AppModel, send: ClaudeSubject) {
    model.copy(model.text.claudePrompt(send))
    model.logSent(send.findings, to: "clipboard")
}

/// "…" in a footer: "Send to Claude…" and "Copy prompt", which serves any
/// assistant; room for more. A malicious package's context is only copied.
struct ClaudeMenu: View {
    @ObservedObject var model: AppModel
    let subject: () -> ClaudeSubject
    let copyOnly: Bool
    let send: () -> Void

    var body: some View {
        let canSend = !copyOnly && model.canSendToClaude()
        Menu {
            if canSend { Button(L("claude.send"), action: send) }
            Button(L("claude.copy_prompt")) { copyPrompt(model: model, send: subject()) }
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .accessibilityLabel(L("action.more")).help(L("action.more"))
    }
}
