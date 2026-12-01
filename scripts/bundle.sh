#!/bin/zsh
# Builds a release binary and wraps it in ProcessSentinel.app under ./dist.
# Optional: SIGN_IDENTITY (signing certificate), NOTARY_PROFILE (notarize and build a .dmg).
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG=${1:-release}
VERSION=0.3.0   # app version; also names the .dmg and the GitHub release tag (v$VERSION)
# Build number: must grow with every release, because Sparkle compares it to decide what is newer.
BUILD=$(git rev-list --count HEAD 2>/dev/null || echo 1)

# Auto-update (Sparkle). The app reads its update feed from the latest GitHub release, and only
# installs downloads signed with the private half of this key, which generate_keys keeps in the
# login keychain under SPARKLE_ACCOUNT.
REPO_URL=$(git remote get-url origin | sed -e 's/\.git$//')
FEED_URL=$REPO_URL/releases/latest/download/appcast.xml
SPARKLE_PUBLIC_KEY="eGUDHXTz7Tj1sfTE6yFJYPltktc+q2uPucWBkmik290="
SPARKLE_ACCOUNT=ProcessSentinel
SPARKLE_BIN=.build/artifacts/sparkle/Sparkle/bin
swift build --build-system native -c "$CONFIG" --product ProcessSentinel
BIN=$(swift build --build-system native -c "$CONFIG" --show-bin-path)

APP=dist/ProcessSentinel.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks"
cp "$BIN/ProcessSentinel" "$APP/Contents/MacOS/ProcessSentinel"

# Sparkle.framework goes inside the app; SwiftPM only tells the binary to look next to itself.
SPARKLE="$APP/Contents/Frameworks/Sparkle.framework"
ditto "$BIN/Sparkle.framework" "$SPARKLE"
rm -rf "$SPARKLE"/{Headers,PrivateHeaders,Modules} "$SPARKLE"/Versions/B/{Headers,PrivateHeaders,Modules}
install_name_tool -add_rpath @executable_path/../Frameworks "$APP/Contents/MacOS/ProcessSentinel"
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"   # regenerate with scripts/make-icon.sh

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>Process Sentinel</string>
    <key>CFBundleDisplayName</key><string>Process Sentinel</string>
    <key>CFBundleIdentifier</key><string>local.processsentinel.app</string>
    <key>CFBundleExecutable</key><string>ProcessSentinel</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleVersion</key><string>$BUILD</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
    <key>SUFeedURL</key><string>$FEED_URL</string>
    <key>SUPublicEDKey</key><string>$SPARKLE_PUBLIC_KEY</string>
    <key>SUEnableAutomaticChecks</key><true/>
</dict>
</plist>
PLIST

# Signing: ad-hoc by default. Set SIGN_IDENTITY to a certificate name or hash to sign with it,
# e.g. SIGN_IDENTITY="Apple Development: ..." or "Developer ID Application: ...".
# Developer ID builds get the hardened runtime and a secure timestamp, as notarization requires.
IDENTITY=${SIGN_IDENTITY:--}
SIGN_ARGS=(--force --sign "$IDENTITY")
[[ "$IDENTITY" == "Developer ID"* ]] && SIGN_ARGS+=(--options runtime --timestamp)
# Sparkle's helpers are signed first, innermost first, then the framework, then the app.
codesign "${SIGN_ARGS[@]}" "$SPARKLE/Versions/B/XPCServices/Installer.xpc"
codesign "${SIGN_ARGS[@]}" --preserve-metadata=entitlements "$SPARKLE/Versions/B/XPCServices/Downloader.xpc"
codesign "${SIGN_ARGS[@]}" "$SPARKLE/Versions/B/Autoupdate"
codesign "${SIGN_ARGS[@]}" "$SPARKLE/Versions/B/Updater.app"
codesign "${SIGN_ARGS[@]}" "$SPARKLE"
codesign "${SIGN_ARGS[@]}" "$APP"

# Notarization (optional): set NOTARY_PROFILE to a keychain profile created once with
#   xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <team>
# Notarizes and staples the app, then packs it into a signed, notarized and stapled disk image
# (app + Applications shortcut) at dist/ProcessSentinel-<version>.dmg.
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
    [[ "$IDENTITY" == "Developer ID"* ]] || { echo "Notarization needs a Developer ID identity" >&2; exit 1; }
    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT

    # 1. The app itself, so the copy people drag out of the image carries its own ticket.
    ditto -c -k --keepParent "$APP" "$TMP/ProcessSentinel.zip"
    xcrun notarytool submit "$TMP/ProcessSentinel.zip" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"

    # 2. The disk image.
    DMG=dist/ProcessSentinel-$VERSION.dmg
    mkdir "$TMP/dmg"
    ditto "$APP" "$TMP/dmg/ProcessSentinel.app"
    ln -s /Applications "$TMP/dmg/Applications"
    rm -f "$DMG"
    hdiutil create -volname "Process Sentinel" -srcfolder "$TMP/dmg" -fs HFS+ -format UDZO -ov "$DMG"
    codesign --force --sign "$IDENTITY" --timestamp "$DMG"
    xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG"
    echo "Notarized $DMG"

    # 3. The update feed: one entry for this version, pointing at the image in its GitHub release.
    #    sign_update prints the sparkle:edSignature and length attributes for the download.
    SIGNATURE=$("$SPARKLE_BIN/sign_update" --account "$SPARKLE_ACCOUNT" "$DMG")
    cat > dist/appcast.xml <<FEED
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
    <channel>
        <title>Process Sentinel</title>
        <link>$REPO_URL/releases</link>
        <item>
            <title>Version $VERSION</title>
            <link>$REPO_URL/releases/tag/v$VERSION</link>
            <pubDate>$(LC_ALL=C date -u "+%a, %d %b %Y %H:%M:%S +0000")</pubDate>
            <sparkle:version>$BUILD</sparkle:version>
            <sparkle:shortVersionString>$VERSION</sparkle:shortVersionString>
            <sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>
            <enclosure url="$REPO_URL/releases/download/v$VERSION/ProcessSentinel-$VERSION.dmg" $SIGNATURE type="application/octet-stream"/>
        </item>
    </channel>
</rss>
FEED
    echo "Wrote dist/appcast.xml"
fi
echo "Built $APP"
