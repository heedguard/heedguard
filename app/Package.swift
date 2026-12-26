// swift-tools-version: 6.0
// The menu bar app. No third-party packages.
// HeedGuardKit holds everything testable without a UI: reading the engine's files
// and building engine invocations. HeedGuard is the thin SwiftUI layer on top.
import PackageDescription

let package = Package(
    name: "HeedGuard",
    defaultLocalization: "en",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "HeedGuardKit", resources: [.process("Resources")]),
        .executableTarget(name: "HeedGuard", dependencies: ["HeedGuardKit"]),
        .testTarget(name: "HeedGuardKitTests", dependencies: ["HeedGuardKit"]),
    ]
)
