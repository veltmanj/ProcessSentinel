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
    dependencies: [
        // Auto-update framework (used by the app only).
        .package(url: "https://github.com/sparkle-project/Sparkle", from: "2.9.0"),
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
            dependencies: ["SentinelCore", .product(name: "Sparkle", package: "Sparkle")]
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
