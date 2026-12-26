import AppKit
import HeedGuardKit
import SwiftUI

/// The menu bar icon: two square brackets, the state inside.
/// States differ by shape, never by colour: a monochrome template image
/// that macOS tints for light, dark and selected bars. No count, no blink,
/// no animation: a long scan has a still icon of its own.
enum MenuBarIcon {
    /// 14 pt of the 18 pt canvas, the height of its neighbours in the bar.
    private static let size: CGFloat = 14

    static func image(_ icon: Panel.Icon) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: true) { _ in
            guard let g = NSGraphicsContext.current?.cgContext else { return false }
            g.translateBy(x: (18 - size) / 2, y: (18 - size) / 2)
            g.setFillColor(.black)
            let path = switch icon {
            case .urgent: StateShape.block(size)
            case .clear: StateShape.brackets(size)
            case .warning: StateShape.brackets(size).adding(StateShape.dot(5, in: size))
            case .stale: StateShape.brackets(size).adding(StateShape.slash(size))
            case .scanning: StateShape.brackets(size).adding(StateShape.ellipsis(size))
            }
            g.addPath(path.cgPath)
            g.fillPath(using: .evenOdd)
            return true
        }
        img.isTemplate = true
        return img
    }
}

/// The shapes of the state icons and the level glyphs, on a square drawing
/// of `n` points, even so that its centre is a whole point: straight corners
/// and ends like the app icon, and edges that are sharp at 1x. Filled with
/// the even-odd rule: no two parts of a shape overlap, except to cut one out
/// of another.
enum StateShape {
    /// Two brackets with a 2 pt stroke and 5 pt arms.
    static func brackets(_ n: CGFloat) -> Path {
        Path { p in
            for (edge, dir) in [(0.0, 1.0), (n, -1.0)] {
                p.addLines([(0, 0), (5, 0), (5, 2), (2, 2), (2, n - 2), (5, n - 2), (5, n), (0, n)]
                    .map { CGPoint(x: edge + dir * $0.0, y: $0.1) })
                p.closeSubpath()
            }
        }
    }

    static func dot(_ d: CGFloat, in n: CGFloat) -> Path {
        Path(ellipseIn: CGRect(x: (n - d) / 2, y: (n - d) / 2, width: d, height: d))
    }

    static func slash(_ n: CGFloat) -> Path {
        Path { p in
            p.move(to: CGPoint(x: n / 2 - 2.75, y: n / 2 + 2.75))
            p.addLine(to: CGPoint(x: n / 2 + 2.75, y: n / 2 - 2.75))
        }.strokedPath(StrokeStyle(lineWidth: 2))
    }

    /// Three 2 pt dots, 1 pt apart.
    static func ellipsis(_ n: CGFloat) -> Path {
        Path { p in
            for x in [-4.0, -1, 2] {
                p.addEllipse(in: CGRect(x: n / 2 + x, y: n / 2 - 1, width: 2, height: 2))
            }
        }
    }

    /// A solid block with a "!" cut out of it, 8 pt tall.
    static func block(_ n: CGFloat) -> Path {
        Path { p in
            p.addRect(CGRect(x: 0, y: 0, width: n, height: n))
            p.addRect(CGRect(x: n / 2 - 1, y: n / 2 - 4, width: 2, height: 5))
            p.addRect(CGRect(x: n / 2 - 1, y: n / 2 + 2, width: 2, height: 2))
        }
    }

    /// A square outline with an "i", 12 pt.
    static let info = Path { p in
        p.addRect(CGRect(x: 0, y: 0, width: 12, height: 12))
        p.addRect(CGRect(x: 1.5, y: 1.5, width: 9, height: 9))
        p.addRect(CGRect(x: 5.25, y: 2.75, width: 1.5, height: 1.5))
        p.addRect(CGRect(x: 5.25, y: 5, width: 1.5, height: 4))
    }
}

private extension Path {
    func adding(_ other: Path) -> Path {
        var p = self
        p.addPath(other)
        return p
    }
}

/// The level's glyph: shape first, colour second. It is
/// decorative; the level is read as a word.
struct LevelGlyph: View {
    let level: FindingsDocument.Level
    private static let size: CGFloat = 12
    @ScaledMetric(relativeTo: .body) private var side = Self.size

    var body: some View {
        let scale = side / Self.size
        path.applying(CGAffineTransform(scaleX: scale, y: scale))
            .fill(color, style: FillStyle(eoFill: true))
            .frame(width: side, height: side)
            // Centred on the capitals of the title beside it.
            .alignmentGuide(.firstTextBaseline) { $0.height / 2 + 4.5 * scale }
            .accessibilityHidden(true)
    }

    private var path: Path {
        switch level {
        case .urgent: StateShape.block(Self.size)
        case .warning: StateShape.dot(8, in: Self.size)
        default: StateShape.info
        }
    }

    private var color: Color {
        switch level {
        case .urgent: .urgent
        case .warning: .warning
        default: .secondary
        }
    }
}
