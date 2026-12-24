#!/bin/bash
# Builds Allotrope.app (macOS menu-bar client) with the bundled `atp` binary.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
APP="$HERE/build/Allotrope.app"

echo "==> building Rust core (release)"
(cd "$ROOT" && cargo build --release -p atp-cli)

echo "==> compiling Swift UI"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
swiftc -O -swift-version 5 \
    "$HERE/Sources/HelperClient.swift" \
    "$HERE/Sources/AppModel.swift" \
    "$HERE/Sources/Views.swift" \
    "$HERE/Sources/main.swift" \
    -framework AppKit -framework SwiftUI -framework Combine \
    -o "$APP/Contents/MacOS/Allotrope"

cp "$HERE/Resources/Info.plist" "$APP/Contents/Info.plist"
cp "$HERE/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
cp "$HERE/Resources/menubar.png" "$APP/Contents/Resources/menubar.png"
cp "$ROOT/assets/logo/allotrope-logo-256.png" "$APP/Contents/Resources/logo.png"
cp "$ROOT/target/release/atp" "$APP/Contents/Resources/atp"
cp "$HERE/Resources/install-helper.sh" "$APP/Contents/Resources/install-helper.sh"
chmod +x "$APP/Contents/MacOS/Allotrope" "$APP/Contents/Resources/atp" "$APP/Contents/Resources/install-helper.sh"

echo "==> ad-hoc signing"
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true
echo "built: $APP"
echo "run:   open '$APP'"
