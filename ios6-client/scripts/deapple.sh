#!/bin/sh
# Reversible script to stop an iOS 6.1.6 iPod touch 4G from phoning home to Apple.
# Run as root on the jailbroken iPod via SSH:
#   sh /Applications/SilentChat.app/deapple.sh
# To revert:
#   sh /Applications/SilentChat.app/deapple.sh --revert

set -eu

DAEMON_DIR="/System/Library/LaunchDaemons"
BACKUP_DIR="/var/root/apple-daemons-disabled"
HOSTS_FILE="/etc/hosts"
MARKER_BEGIN="# BEGIN SILENTCHAT DEAPPLE"
MARKER_END="# END SILENTCHAT DEAPPLE"

# Note: Do NOT disable com.apple.CrashHousekeeping.plist — Aquila untethered jailbreak hooks it at boot!
APPLE_DAEMONS="
com.apple.apsd.plist
com.apple.itunesstored.plist
com.apple.ubd.plist
com.apple.gamed.plist
com.apple.mobile.softwareupdated.plist
com.apple.OTACrashCopier.plist
com.apple.ReportCrash.DirectoryService.plist
com.apple.ReportCrash.Jetsam.plist
com.apple.ReportCrash.SafetyNet.plist
com.apple.ReportCrash.SimulateCrash.plist
com.apple.ReportCrash.StackShot.plist
com.apple.DumpPanic.plist
com.apple.locationd.plist
"

if [ "${1:-}" = "--revert" ]; then
    echo "Restoring disabled Apple LaunchDaemons..."
    if [ -d "$BACKUP_DIR" ]; then
        for f in "$BACKUP_DIR"/*.plist; do
            [ -f "$f" ] || continue
            base=$(basename "$f")
            mv "$f" "$DAEMON_DIR/$base"
            launchctl load -w "$DAEMON_DIR/$base" 2>/dev/null || true
        done
    fi
    if [ -f "$HOSTS_FILE" ]; then
        sed "/$MARKER_BEGIN/,/$MARKER_END/d" "$HOSTS_FILE" > "${HOSTS_FILE}.tmp"
        mv "${HOSTS_FILE}.tmp" "$HOSTS_FILE"
    fi
    echo "Reverted. Reboot the iPod."
    exit 0
fi

mkdir -p "$BACKUP_DIR"
for plist in $APPLE_DAEMONS; do
    if [ -f "$DAEMON_DIR/$plist" ]; then
        echo "Disabling $plist"
        launchctl unload -w "$DAEMON_DIR/$plist" 2>/dev/null || true
        mv "$DAEMON_DIR/$plist" "$BACKUP_DIR/$plist"
    fi
done

# Strip any previous block then append Apple null-routes
if [ -f "$HOSTS_FILE" ]; then
    sed "/$MARKER_BEGIN/,/$MARKER_END/d" "$HOSTS_FILE" > "${HOSTS_FILE}.tmp"
    mv "${HOSTS_FILE}.tmp" "$HOSTS_FILE"
fi

cat <<EOF >> "$HOSTS_FILE"
$MARKER_BEGIN
0.0.0.0 captive.apple.com
0.0.0.0 init.push.apple.com
0.0.0.0 courier.push.apple.com
0.0.0.0 1-courier.push.apple.com
0.0.0.0 mesu.apple.com
0.0.0.0 gsp1.apple.com
0.0.0.0 configuration.apple.com
0.0.0.0 metrics.icloud.com
0.0.0.0 xp.apple.com
0.0.0.0 ax.init.itunes.apple.com
0.0.0.0 albert.apple.com
0.0.0.0 gs.apple.com
$MARKER_END
EOF

echo "Done! Apple phone-home daemons disabled (backup in $BACKUP_DIR)."
echo "Tip: Keep accurate NTP time via pool.ntp.org so TLS 1.3 certs validate."
echo "Reboot the iPod for changes to take full effect."
