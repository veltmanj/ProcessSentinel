#!/bin/zsh
# Builds a release binary and wraps it in ProcessSentinel.app under ./dist.
# Optional: SIGN_IDENTITY (signing certificate), NOTARY_PROFILE (notarize and build a .dmg).
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG=${1:-release}
VERSION=0.2.1   # app version; also names the .dmg and the GitHub release tag (v$VERSION)
swift build --build-system native -c "$CONFIG" --product ProcessSentinel
BIN=$(swift build --build-system native -c "$CONFIG" --show-bin-path)

APP=dist/ProcessSentinel.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/ProcessSentinel" "$APP/Contents/MacOS/ProcessSentinel"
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
    <key>CFBundleVersion</key><string>3</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST

# Signing: ad-hoc by default. Set SIGN_IDENTITY to a certificate name or hash to sign with it,
# e.g. SIGN_IDENTITY="Apple Development: ..." or "Developer ID Application: ...".
# Developer ID builds get the hardened runtime and a secure timestamp, as notarization requires.
IDENTITY=${SIGN_IDENTITY:--}
SIGN_ARGS=(--force --sign "$IDENTITY")
[[ "$IDENTITY" == "Developer ID"* ]] && SIGN_ARGS+=(--options runtime --timestamp)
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
fi
echo "Built $APP"
