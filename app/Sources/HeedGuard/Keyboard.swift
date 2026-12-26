import AppKit
import HeedGuardKit
import SwiftUI

/// A line of a list the keyboard can reach (Accessibility):
/// always focusable, not only with the system's keyboard navigation on.
/// Return opens it, ⌘C copies its command, ↑ and ↓ move to the next line,
/// and a folded line opens with Space or → and closes with ←. Focus shows
/// the same highlight as the pointer.
struct KeyItem<F: Hashable>: ViewModifier {
    let id: F
    var focus: FocusState<F?>.Binding
    /// Return, or Space on a folded line.
    let activate: () -> Void
    /// ⌘C: copy its command, when it has one.
    var copy: (() -> Void)?
    /// → and ← on a folded line: open it (true) or close it (false).
    var fold: ((Bool) -> Void)?
    /// ↑ (-1) and ↓ (1).
    let move: (Int) -> Void
    /// Something happens on a click: it answers to the pointer too. The
    /// verdict only takes the focus.
    var clickable = true

    func body(content: Content) -> some View {
        let focused = focus.wrappedValue == id
        let base = content
            .modifier(Hover(shape: .row, focused: focused, pointer: clickable))
            .focusable()
            .focused(focus, equals: id)
            .onMoveCommand { d in
                switch d {
                case .up: move(-1)
                case .down: move(1)
                case .right: fold?(true)
                case .left: fold?(false)
                @unknown default: break
                }
            }
        if #available(macOS 14, *) {
            base
                .focusEffectDisabled()
                .onKeyPress(phases: .down) { press in
                    switch press.key {
                    case .return:
                        activate()
                        return .handled
                    case .space where fold != nil:
                        activate()
                        return .handled
                    default:
                        if press.characters == "c" && press.modifiers == .command, let copy {
                            copy()
                            return .handled
                        }
                        return .ignored
                    }
                }
        } else {
            base
        }
    }
}

extension View {
    func keyItem<F: Hashable>(_ id: F, focus: FocusState<F?>.Binding, activate: @escaping () -> Void,
                              copy: (() -> Void)? = nil, fold: ((Bool) -> Void)? = nil,
                              move: @escaping (Int) -> Void, clickable: Bool = true) -> some View {
        modifier(KeyItem(id: id, focus: focus, activate: activate, copy: copy, fold: fold, move: move, clickable: clickable))
    }

    /// A second "Back" shortcut, ⌘[, besides Escape on the visible button.
    func backShortcut(_ back: @escaping () -> Void) -> some View {
        shortcut("[", back)
    }

    /// A ⌘ shortcut with no visible control of its own.
    func shortcut(_ key: KeyEquivalent, _ action: @escaping () -> Void) -> some View {
        background(
            Button(action: action) { EmptyView() }
                .keyboardShortcut(key, modifiers: .command)
                .opacity(0)
                .frame(width: 0, height: 0)
                .accessibilityHidden(true)
        )
    }
}

/// Makes the panel's window the key window each time it is shown.
/// Opened from the keyboard (Control-F8, then Return on the icon), the menu
/// bar keeps the focus and Tab does nothing in the panel; opened with the
/// pointer, the window becomes key by itself.
///
/// It also says when the window shows and hides.
struct TakesKeyFocus: NSViewRepresentable {
    let visible: (Bool) -> Void

    func makeNSView(context: Context) -> KeyView {
        let v = KeyView()
        v.visible = visible
        return v
    }
    func updateNSView(_ view: KeyView, context: Context) { view.visible = visible }

    final class KeyView: NSView {
        var visible: (Bool) -> Void = { _ in }
        private var shown: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let shown { NotificationCenter.default.removeObserver(shown) }
            shown = nil
            guard let window else { return }
            shown = NotificationCenter.default.addObserver(
                forName: NSWindow.didChangeOcclusionStateNotification, object: window, queue: .main
            ) { [weak self, weak window] _ in
                MainActor.assumeIsolated {
                    guard let window else { return }
                    let on = window.occlusionState.contains(.visible)
                    self?.visible(on)
                    guard on else { return }
                    Self.takeKey(window)
                }
            }
            Self.takeKey(window)
        }

        static func takeKey(_ window: NSWindow) {
            guard window.isVisible, !window.isKeyWindow else { return }
            NSApp.activate(ignoringOtherApps: true)
            window.makeKey()
        }
    }
}
