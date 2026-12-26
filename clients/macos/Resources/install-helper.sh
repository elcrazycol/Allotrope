#!/bin/sh
# Installs the privileged Allotrope helper as a launchd daemon.
# Invoked by the app through osascript with administrator privileges:
#   install-helper.sh <atp-binary> <socket-path> <console-uid>
set -eu
ATP="$1"
SOCK="$2"
CONSOLE_UID="$3"
LABEL="wtfchan.allotrope.helper"
DEST="/Library/PrivilegedHelperTools/$LABEL"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG="/var/log/allotrope-helper.log"
SOCKDIR=$(dirname "$SOCK")

mkdir -p /Library/PrivilegedHelperTools "$SOCKDIR"
chown "$CONSOLE_UID:20" "$SOCKDIR" 2>/dev/null || true
chmod 700 "$SOCKDIR"

launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
sleep 0.2
rm -f "$SOCK"

install -m 755 -o root -g wheel "$ATP" "$DEST"

ESC=$(printf '%s' "$SOCK" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$DEST</string>
        <string>helper</string>
        <string>--socket</string>
        <string>$ESC</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardOutPath</key>
    <string>$LOG</string>
    <key>StandardErrorPath</key>
    <string>$LOG</string>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>4096</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>4096</integer>
    </dict>
</dict>
</plist>
PLIST
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

launchctl enable "system/$LABEL" >/dev/null 2>&1 || true
launchctl bootstrap system "$PLIST"

i=0
while [ "$i" -lt 40 ]; do
    [ -S "$SOCK" ] && break
    sleep 0.1
    i=$((i + 1))
done
if [ ! -S "$SOCK" ]; then
    echo "helper socket did not appear: $SOCK" >&2
    exit 1
fi
chmod 666 "$SOCK"
exit 0
