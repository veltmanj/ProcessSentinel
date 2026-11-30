#!/bin/zsh
# Runs the test suite. With only the Command Line Tools installed, Swift Testing lives
# outside the default framework search path, so it is passed explicitly.
set -euo pipefail
cd "$(dirname "$0")/.."
FW="$(xcode-select -p)/Library/Developer/Frameworks"
[[ -d "$FW" ]] || FW="$(xcode-select -p)/Platforms/MacOSX.platform/Developer/Library/Frameworks"
swift test --build-system native -Xswiftc -F"$FW" -Xlinker -F"$FW" -Xlinker -rpath -Xlinker "$FW" "$@"
