// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ProcessSentinel",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "ProcessSentinel", targets: ["ProcessSentinel"]),
        .executable(name: "sentinel", targets: ["sentinel"]),
        .library(name: "SentinelCore", targets: ["SentinelCore"]),
    ],
    targets: [
        // Scanning, risk scoring, ledger and enforcement. No UI code here.
        .target(
            name: "SentinelCore",
            linkerSettings: [.linkedFramework("Security")]
        ),
        // SwiftUI front end.
        .executableTarget(
            name: "ProcessSentinel",
            dependencies: ["SentinelCore"]
        ),
        // Headless command-line scanner (read-only).
        .executableTarget(
            name: "sentinel",
            dependencies: ["SentinelCore"]
        ),
        .testTarget(
            name: "SentinelCoreTests",
            dependencies: ["SentinelCore"]
        ),
    ],
    swiftLanguageModes: [.v5]
)
