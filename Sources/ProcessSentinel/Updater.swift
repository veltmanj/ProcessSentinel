import Combine
import Foundation
import Sparkle

/// Wraps Sparkle's updater for SwiftUI.
///
/// Updates are only available in the bundled app: its Info.plist carries the feed URL and the
/// public key that update downloads are verified against. When run as a bare SwiftPM executable
/// (`swift run`) there is no feed, and the updater stays off.
@MainActor
final class UpdaterModel: ObservableObject {
    private let controller: SPUStandardUpdaterController?

    @Published private(set) var canCheckForUpdates = false
    @Published var automaticallyChecks = false {
        didSet {
            guard let updater = controller?.updater, updater.automaticallyChecksForUpdates != automaticallyChecks else { return }
            updater.automaticallyChecksForUpdates = automaticallyChecks
        }
    }

    init() {
        guard Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil else {
            controller = nil
            return
        }
        let controller = SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
        self.controller = controller
        automaticallyChecks = controller.updater.automaticallyChecksForUpdates
        controller.updater.publisher(for: \.canCheckForUpdates).assign(to: &$canCheckForUpdates)
    }

    var isAvailable: Bool { controller != nil }
    var lastCheck: Date? { controller?.updater.lastUpdateCheckDate }

    var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "development build"
    }

    func checkForUpdates() {
        controller?.checkForUpdates(nil)
    }
}
