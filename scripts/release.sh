#!/bin/zsh
# Builds the notarized disk image and publishes it as a GitHub release tagged v<version>.
# Needs SIGN_IDENTITY (a "Developer ID Application: ..." certificate), NOTARY_PROFILE and the
# GitHub CLI (gh), logged in. Bump VERSION in scripts/bundle.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${SIGN_IDENTITY:?set SIGN_IDENTITY to your Developer ID Application certificate}"
: "${NOTARY_PROFILE:?set NOTARY_PROFILE to your notarytool keychain profile}"

if [[ -n "$(git status --porcelain)" ]]; then
    echo "Working tree has uncommitted changes; commit them before releasing." >&2
    exit 1
fi
git fetch --quiet origin
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse '@{u}')" ]]; then
    echo "HEAD differs from its upstream; push (or pull) before releasing." >&2
    exit 1
fi

./scripts/bundle.sh
VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" dist/ProcessSentinel.app/Contents/Info.plist)
DMG=dist/ProcessSentinel-$VERSION.dmg

gh release create "v$VERSION" "$DMG" --target "$(git rev-parse HEAD)" \
    --title "Process Sentinel $VERSION" --generate-notes "$@"
