#!/bin/zsh
# Builds the notarized disk image and publishes it, with the update feed (appcast.xml), as a
# GitHub release tagged v<version>. Installed copies find the update through that feed.
# Needs SIGN_IDENTITY (a "Developer ID Application: ..." certificate), NOTARY_PROFILE and the
# GitHub CLI (gh), logged in. Bump VERSION in scripts/bundle.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${SIGN_IDENTITY:?set SIGN_IDENTITY to your Developer ID Application certificate}"
: "${NOTARY_PROFILE:?set NOTARY_PROFILE to your notarytool keychain profile}"

# Homebrew's bin directory is not on the PATH of every shell (e.g. non-login shells).
GH=$(command -v gh || true)
for candidate in /opt/homebrew/bin/gh /usr/local/bin/gh; do
    [[ -z "$GH" && -x "$candidate" ]] && GH=$candidate
done
[[ -n "$GH" ]] || { echo "GitHub CLI (gh) not found; install it from https://cli.github.com" >&2; exit 1; }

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

"$GH" release create "v$VERSION" "$DMG" dist/appcast.xml --target "$(git rev-parse HEAD)" \
    --title "Process Sentinel $VERSION" --generate-notes "$@"
