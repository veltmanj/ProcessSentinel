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

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>Process Sentinel</string>
    <key>CFBundleDisplayName</key><string>Process Sentinel</string>
    <key>CFBundleIdentifier</key><string>local.processsentinel.app</string>
    <key>CFBundleExecutable</key><string>ProcessSentinel</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>0.1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
</dict>
</plist>
PLIST

codesign --force --sign - "$APP"
echo "Built $APP"
