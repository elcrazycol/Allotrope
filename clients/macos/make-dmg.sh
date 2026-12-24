#!/bin/bash
# Build a styled Allotrope macOS DMG from an already built .app bundle.
# Usage: make-dmg.sh [path/to/Allotrope.app] [background-image] [output.dmg]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="${1:-$HERE/build/Allotrope.app}"
BG="${2:-$HERE/Resources/dmg-background.jpeg}"
OUT="${3:-$HERE/dist/Allotrope-macOS.dmg}"
VOLNAME="${DMG_VOLNAME:-Allotrope}"

[ -d "$APP" ] || { echo "app bundle not found: $APP" >&2; exit 1; }
[ -f "$BG" ] || { echo "dmg background not found: $BG" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/atp-dmg.XXXXXX")"
MNT=""
cleanup() {
  [ -n "$MNT" ] && hdiutil detach "$MNT" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT
mkdir -p "$TMP/stage/.background"

# Preserve bundle metadata, symlinks, and signatures.
ditto "$APP" "$TMP/stage/Allotrope.app"
ln -s /Applications "$TMP/stage/Applications"
# Finder displays DMG background at 1x points; provide 672x378 (1x) and 1344x756 (@2x).
# Explicit DPI: Finder draws background at physical size (points = pixels * 72 / dpi).
sips -s format png -s dpiWidth 72 -s dpiHeight 72 -z 378 672 "$BG" --out "$TMP/stage/.background/background.png" >/dev/null
sips -s format png -s dpiWidth 144 -s dpiHeight 144 -z 756 1344 "$BG" --out "$TMP/stage/.background/background@2x.png" >/dev/null
cp "$HERE/Resources/AppIcon.icns" "$TMP/stage/.VolumeIcon.icns"

RW="$TMP/Allotrope-rw.dmg"
echo "==> building DMG filesystem"
hdiutil create -srcfolder "$TMP/stage" -volname "$VOLNAME" -fs HFS+ -format UDRW -ov "$RW" >/dev/null
ATTACH_OUT="$(hdiutil attach -readwrite -noverify -noautoopen "$RW")"
MNT="$(printf '%s\n' "$ATTACH_OUT" | awk -F'\t' '/\/Volumes\// {gsub(/^ +| +$/, "", $NF); print $NF; exit}')"
if [ -z "$MNT" ] || [ ! -d "$MNT" ]; then
  echo "failed to mount read-write DMG image" >&2
  printf '%s\n' "$ATTACH_OUT" >&2
  exit 1
fi

# Custom volume icon (cosmetic, ignore on runners without SetFile).
xcrun SetFile -a C "$MNT" >/dev/null 2>&1 || SetFile -a C "$MNT" >/dev/null 2>&1 || true

echo "==> arranging Finder window"
layout_ok=0
for attempt in 1 2 3; do
  if osascript - "$VOLNAME" >/dev/null 2>&1 <<'APPLESCRIPT'
on run argv
  set volName to item 1 of argv
  tell application "Finder"
    tell disk volName
      open
      set current view of container window to icon view
      set toolbar visible of container window to false
      set statusbar visible of container window to false
      set the bounds of container window to {120, 120, 792, 526}
      set viewOptions to the icon view options of container window
      set arrangement of viewOptions to not arranged
      set icon size of viewOptions to 128
      set background picture of viewOptions to file ".background:background.png"
      set position of item "Allotrope.app" of container window to {168, 189}
      set position of item "Applications" of container window to {504, 189}
      update without registering applications
      delay 1
      close
      open
      delay 0.4
      close
    end tell
  end tell
end run
APPLESCRIPT
  then
    layout_ok=1
    break
  fi
  sleep 1
done
if [ "$layout_ok" != "1" ]; then
  echo "warning: Finder layout step failed; building DMG without custom icon layout" >&2
fi
sync
sleep 0.5
hdiutil detach "$MNT" >/dev/null

MNT=""
MNT=""
echo "==> compressing DMG"
hdiutil convert "$RW" -format UDZO -imagekey zlib-level=9 -o "$OUT" >/dev/null
shasum -a 256 "$OUT" | awk '{print $1}' > "$OUT.sha256"
echo "built: $OUT ($(du -h "$OUT" | awk '{print $1}'))"
