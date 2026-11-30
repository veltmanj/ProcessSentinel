import Foundation

/// Apple Developer Team IDs of mainstream software vendors. Processes signed with a valid
/// Developer ID / App Store signature from one of these teams are considered accounted for.
///
/// Verify or extend a team ID with:  codesign -dv /Applications/Some.app 2>&1 | grep TeamIdentifier
/// User additions are stored in ~/Library/Application Support/ProcessSentinel/trusted-vendors.json.
public struct TrustedVendors: Codable, Sendable {
    public var vendors: [String: String]   // teamID -> vendor name

    public static let defaults: [String: String] = [
        "UBF8T346G9": "Microsoft",
        "EQHXZ8M8AV": "Google",
        "G7HH3F8CAK": "Dropbox",
        "JQ525L2MZD": "Adobe",
        "BJ4HAAB9B3": "Zoom",
        "BQR82RBBHL": "Slack",
        "43AQ936H96": "Mozilla",
        "2FNC3A47ZF": "Spotify",
        "2BUA8C4S2C": "1Password (AgileBits)",
        "9BNSXJN65R": "Docker",
        "2ZEFAR8TH3": "JetBrains",
        "KL8N8XSYF4": "Brave",
        "U68MSDN6DR": "Signal",
        "57T9237FN3": "WhatsApp",
        "53Q6R32WPB": "Discord",
        "6N38VWS5BX": "Telegram",
        "QED4VVPZWA": "Logitech",
        "MXGJJ98X76": "Valve (Steam)",
        "VB5E2TV963": "Oracle",
        "EG7KH642X6": "VMware",
        "4C6364ACXT": "Parallels",
        "A2P9LX4JPN": "Opera",
        "GVZRY6KDKR": "Malwarebytes",
        "T8RA8NE3B7": "Figma",
        "Q6L2SF6YDW": "Anthropic",
        "2DC432GLL2": "OpenAI",
        "JCDTMS22B4": "Eclipse Foundation",
        "W5W395V82Y": "NordVPN",
    ]

    public init(vendors: [String: String] = TrustedVendors.defaults) {
        self.vendors = vendors
    }

    public func vendorName(teamID: String?) -> String? {
        teamID.flatMap { vendors[$0] }
    }
}
