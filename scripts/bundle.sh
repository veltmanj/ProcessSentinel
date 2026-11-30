#!/bin/zsh
# Builds a release binary and wraps it in ProcessSentinel.app (ad-hoc signed) under ./dist.
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIG=${1:-release}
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
    <key>CFBundleShortVersionString</key><string>0.1.0</string>
    <key>CFBundleVersion</key><string>1</string>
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
# Uploads the app to Apple, waits for the verdict, staples the ticket and zips the result.
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
    [[ "$IDENTITY" == "Developer ID"* ]] || { echo "Notarization needs a Developer ID identity" >&2; exit 1; }
    ZIP=dist/ProcessSentinel.zip
    ditto -c -k --keepParent "$APP" "$ZIP"
    xcrun notarytool submit "$ZIP" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$APP"
    ditto -c -k --keepParent "$APP" "$ZIP"   # re-zip with the stapled ticket
    echo "Notarized $ZIP"
fi
echo "Built $APP"
