import Foundation
import HeedGuardKit
import ServiceManagement

/// Command-line flags the cask runs before the app has any window:
///
///   --unregister    unregister the bundled LaunchAgent and leave a marker if it
///                   was enabled (cask uninstall, also run by `brew upgrade`)
///   --reregister    register it again if the marker is under 10 minutes old,
///                   then delete the marker (run by what the cask's
///                   uninstall leaves waiting for the new version)
///   --agent-status  print the agent's status
///
/// Each prints one line per agent and exits. Without a flag the app starts.
enum AgentCommands {
    static let marker = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Caches/HeedGuard/reregister.json")

    static func runIfRequested(_ args: [String]) {
        let flags = ["--unregister", "--reregister", "--agent-status"]
        guard let flag = args.dropFirst().first(where: flags.contains) else { return }
        let svc = SMAppService.agent(plistName: BundledAgent.plistName)
        switch flag {
        case "--unregister":
            writeMarker(enabled: svc.status == .enabled)
            // macOS reports a never-registered agent as notFound too, so only
            // notRegistered is skipped; unregistering a missing one just fails.
            if svc.status != .notRegistered {
                do { try svc.unregister() } catch { if svc.status != .notFound { fail("unregister", error) } }
            }
        case "--reregister":
            reregister()
        default:
            break
        }
        print("\(BundledAgent.plistName): \(describe(svc.status))")
        exit(0)
    }

    private static func writeMarker(enabled: Bool) {
        let fm = FileManager.default
        guard enabled else { try? fm.removeItem(at: marker); return }
        do {
            try fm.createDirectory(at: marker.deletingLastPathComponent(), withIntermediateDirectories: true)
            try ReregisterMarker(writtenAt: Date(), agents: [BundledAgent.plistName]).encoded()
                .write(to: marker, options: .atomic)
        } catch {
            fail("marker", error)
        }
    }

    private static func reregister() {
        guard let data = try? Data(contentsOf: marker) else { print("reregister: no marker"); return }
        defer { try? FileManager.default.removeItem(at: marker) }
        switch ReregisterMarker.verdict(data, now: Date(), known: [BundledAgent.plistName]) {
        case .unreadable:
            print("reregister: unreadable marker")
        case .stale(let s):
            print("reregister: stale marker (\(s) s)")
        case .reregister(let plists):
            for p in plists {
                do { try SMAppService.agent(plistName: p).register() } catch { fail("register \(p)", error) }
            }
        }
        retirePhase1Agent()
    }

    /// After an upgrade too, in case the app is not opened after an upgrade:
    /// once the bundle's agent runs, the engine removes the command-line beta's.
    private static func retirePhase1Agent() {
        guard SMAppService.agent(plistName: BundledAgent.plistName).status == .enabled else { return }
        let inv = Engine.bundled().scheduleRetire()
        let p = Process()
        p.executableURL = inv.executable
        p.arguments = inv.arguments
        p.standardInput = FileHandle.nullDevice
        do {
            try p.run()
            p.waitUntilExit()
        } catch {
            fail("schedule retire", error)
        }
    }

    static func describe(_ s: SMAppService.Status) -> String {
        switch s {
        case .notRegistered: return "not registered"
        case .enabled: return "enabled"
        case .requiresApproval: return "requires approval"
        case .notFound: return "not found"
        @unknown default: return "unknown"
        }
    }

    private static func fail(_ what: String, _ error: Error) {
        let e = error as NSError
        FileHandle.standardError.write(Data("\(what): \(e.domain) \(e.code) \(e.localizedDescription)\n".utf8))
    }
}
