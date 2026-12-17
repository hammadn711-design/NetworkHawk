#!/bin/bash
set -Eeuo pipefail

if [[ $EUID -eq 0 ]]; then
    echo "Run as your normal Kali user, not root."
    exit 1
fi

APP_DIR="/opt/NetworkHawk"
HELPER="/usr/local/sbin/networkhawk-firewall"
RESTORE="/usr/local/sbin/networkhawk-restore-blocks"
SERVICE="/etc/systemd/system/networkhawk-firewall.service"
SUDOERS="/etc/sudoers.d/networkhawk-firewall"
BACKUP="/var/backups/networkhawk-installer"
LAUNCHER="/usr/local/bin/networkhawk"
DESKTOP="$HOME/.local/share/applications/networkhawk.desktop"

sudo -v

PREVIOUS_STATE="$(sudo cat "$BACKUP/service-enabled-state" 2>/dev/null || echo unknown)"

echo "Stopping NetworkHawk service..."
sudo systemctl disable --now networkhawk-firewall.service 2>/dev/null || true

restore_file() {
    local original="$1"
    local saved="$BACKUP$1"

    if sudo test -e "$saved"; then
        sudo cp -a "$saved" "$original"
        echo "Restored: $original"
    else
        sudo rm -f "$original"
        echo "Removed: $original"
    fi
}

restore_file "$HELPER"
restore_file "$RESTORE"
restore_file "$SERVICE"
restore_file "$SUDOERS"

echo "Restoring previous application directory if available..."
if sudo test -d "$BACKUP/opt/NetworkHawk"; then
    sudo rm -rf "$APP_DIR"
    sudo cp -a "$BACKUP/opt/NetworkHawk" "$APP_DIR"
else
    sudo rm -rf "$APP_DIR"
fi

sudo rm -f "$LAUNCHER"
rm -f "$DESKTOP"

sudo systemctl daemon-reload

if [[ "$PREVIOUS_STATE" == "enabled" ]] &&
   sudo test -f "$SERVICE"; then
    sudo systemctl enable networkhawk-firewall.service
    echo "Previous firewall service enabled state restored."
fi

echo
echo "NetworkHawk application removed."
echo "User database preserved: $HOME/.local/share/networkhawk/"
echo "Firewall table left untouched."
echo "System backups preserved at: $BACKUP"
