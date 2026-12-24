#!/bin/bash
# Builds a universal (arm64 + x86_64) Allotrope.app for macOS 11+ with the
# bundled `atp` binary, then packages a styled DMG and a fallback ZIP.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
APP="$HERE/build/Allotrope.app"
DIST="$HERE/dist"
DMG="$DIST/Allotrope-macOS.dmg"
ZIP="$DIST/Allotrope-macOS.zip"
MACOS_MIN_VERSION="${MACOS_MIN_VERSION:-11.0}"
RUST_TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)
SWIFT_SOURCES=(
  "$HERE/Sources/HelperClient.swift"
  "$HERE/Sources/AppModel.swift"
  "$HERE/Sources/Views.swift"
  "$HERE/Sources/main.swift"
)

echo "==> ensuring Rust targets for universal build"
for target in "${RUST_TARGETS[@]}"; do
  if ! rustup target list --installed 2>/dev/null | grep -qx "$target"; then
    echo "    installing $target"
    rustup target add "$target"
  fi
done

echo "==> building Rust core (release, universal)"
for target in "${RUST_TARGETS[@]}"; do
  (cd "$ROOT" && cargo build --release --locked -p atp-cli --bin atp --target "$target")
done

APP_ARM="$ROOT/target/aarch64-apple-darwin/release/atp"
APP_X86="$ROOT/target/x86_64-apple-darwin/release/atp"

echo "==> compiling Swift UI (universal, macOS ${MACOS_MIN_VERSION}+)"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$HERE/build/swift"
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
for arch in arm64 x86_64; do
  swiftc -O -swift-version 5 -sdk "$SDK_PATH" \
    -target "${arch}-apple-macos${MACOS_MIN_VERSION}" \
    "${SWIFT_SOURCES[@]}" \
    -framework AppKit -framework SwiftUI -framework Combine \
    -o "$HERE/build/swift/Allotrope-$arch"
done
lipo -create \
  "$HERE/build/swift/Allotrope-arm64" \
  "$HERE/build/swift/Allotrope-x86_64" \
  -output "$APP/Contents/MacOS/Allotrope"
rm -rf "$HERE/build/swift"

echo "==> bundling app resources"
cp "$HERE/Resources/Info.plist" "$APP/Contents/Info.plist"
plutil -replace LSMinimumSystemVersion -string "$MACOS_MIN_VERSION" "$APP/Contents/Info.plist"
cp "$HERE/Resources/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
cp "$HERE/Resources/menubar.png" "$APP/Contents/Resources/menubar.png"
cp "$ROOT/assets/logo/allotrope-logo-256.png" "$APP/Contents/Resources/logo.png"
cp "$HERE/Resources/install-helper.sh" "$APP/Contents/Resources/install-helper.sh"
lipo -create "$APP_ARM" "$APP_X86" -output "$APP/Contents/Resources/atp"
chmod +x "$APP/Contents/MacOS/Allotrope" "$APP/Contents/Resources/atp" "$APP/Contents/Resources/install-helper.sh"

echo "==> ad-hoc signing"
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true

echo "==> packaging DMG and ZIP"
mkdir -p "$DIST"
rm -f "$DMG" "$DMG.sha256" "$ZIP"
"$HERE/make-dmg.sh" "$APP" "$HERE/Resources/dmg-background.jpeg" "$DMG"
(cd "$HERE/build" && ditto -c -k --sequesterRsrc --keepParent Allotrope.app "$ZIP")

echo "built app: $APP ($(lipo -archs "$APP/Contents/MacOS/Allotrope"), helper: $(lipo -archs "$APP/Contents/Resources/atp"), macOS ${MACOS_MIN_VERSION}+)"
echo "built dmg: $DMG ($(du -h "$DMG" | awk '{print $1}'))"
echo "built zip: $ZIP ($(du -h "$ZIP" | awk '{print $1}'))"
echo "run:       open '$APP'"
