import HeedGuardKit
import SwiftUI

/// "…" in a footer: "Copy prompt for Claude", the whole message with every
/// location and its command; room for more. Nothing is sent or opened: it
/// works without Claude, and the user pastes it where they want.
struct ClaudeMenu: View {
    @ObservedObject var model: AppModel
    let subject: () -> ClaudeSubject

    var body: some View {
        Menu {
            Button(L("claude.copy_prompt")) {
                let s = subject()
                model.copy(model.text.claudePrompt(s))
                model.logPrompt(s.findings)
            }
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .accessibilityLabel(L("action.more")).help(L("action.more"))
    }
}
