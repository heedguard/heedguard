import HeedGuardKit
import SwiftUI

/// An interface string from the catalog in HeedGuardKit. Views take the
/// result as a plain String, so SwiftUI never looks it up again.
func L(_ key: String, _ args: CVarArg...) -> String {
    let l = L10n.system
    return args.isEmpty ? l(key) : String(format: l(key), locale: l.locale, arguments: args)
}

@main
struct HeedGuardApp: App {
    @StateObject private var model: AppModel

    init() {
        AgentCommands.runIfRequested(CommandLine.arguments)
        NotifyCommand.runIfRequested(CommandLine.arguments)
        _model = StateObject(wrappedValue: AppModel())
    }

    var body: some Scene {
        MenuBarExtra {
            PanelView(model: model)
        } label: {
            // The icon's label and tooltip is the verdict.
            Image(nsImage: MenuBarIcon.image(model.icon))
                .accessibilityLabel(model.iconLabel)
                .help(model.iconLabel)
        }
        .menuBarExtraStyle(.window)
    }
}

