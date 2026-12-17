#!/bin/bash
set -Eeuo pipefail

APP_NAME="NetworkHawk"
APP_DIR="/opt/NetworkHawk"
HELPER="/usr/local/sbin/networkhawk-firewall"
RESTORE="/usr/local/sbin/networkhawk-restore-blocks"
SERVICE="/etc/systemd/system/networkhawk-firewall.service"
SUDOERS="/etc/sudoers.d/networkhawk-firewall"
BACKUP="/var/backups/networkhawk-installer"

if [[ $EUID -eq 0 ]]; then
    echo "Run this installer as your normal Kali user, not root."
    exit 1
fi

TARGET_USER="$(id -un)"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
PACKAGE_DIR="$(cd "$(dirname "$0")" && pwd)"

if [[ -z "$TARGET_HOME" || ! -d "$TARGET_HOME" ]]; then
    echo "Could not determine the current user's home directory."
    exit 1
fi

if ! command -v sudo >/dev/null 2>&1; then
    echo "sudo is required."
    exit 1
fi

echo "Installing $APP_NAME for: $TARGET_USER"
echo "Home directory: $TARGET_HOME"

sudo -v

echo
echo "===== INSTALLING SYSTEM DEPENDENCIES ====="
sudo apt-get update
sudo apt-get install -y \
    python3 python3-venv python3-pip \
    nftables wireshark-common tshark

echo
echo "===== BACKING UP EXISTING SYSTEM FILES ====="
sudo install -d -m 700 "$BACKUP"

if systemctl is-enabled --quiet networkhawk-firewall.service 2>/dev/null; then
    echo enabled | sudo tee "$BACKUP/service-enabled-state" >/dev/null
else
    echo disabled | sudo tee "$BACKUP/service-enabled-state" >/dev/null
fi

backup_file() {
    local file="$1"
    if [[ -e "$file" && ! -e "$BACKUP$(dirname "$file")/$(basename "$file")" ]]; then
        sudo install -d "$BACKUP$(dirname "$file")"
        sudo cp -a "$file" "$BACKUP$(dirname "$file")/"
    fi
}

backup_file "$HELPER"
backup_file "$RESTORE"
backup_file "$SERVICE"
backup_file "$SUDOERS"

if [[ -d "$APP_DIR" && ! -e "$BACKUP/opt/NetworkHawk" ]]; then
    sudo install -d "$BACKUP/opt"
    sudo cp -a "$APP_DIR" "$BACKUP/opt/"
fi

echo
echo "===== INSTALLING APPLICATION ====="
sudo rm -rf "$APP_DIR"
sudo install -d -m 755 "$APP_DIR"
sudo cp -a "$PACKAGE_DIR/." "$APP_DIR/"
sudo rm -rf "$APP_DIR/scripts/__pycache__"

echo
echo "===== CREATING PYTHON ENVIRONMENT ====="
sudo python3 -m venv "$APP_DIR/.venv"
sudo "$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
sudo "$APP_DIR/.venv/bin/python" -m pip install -r "$APP_DIR/requirements.txt"

echo
echo "===== INSTALLING FIREWALL HELPERS ====="
sudo install -o root -g root -m 755 \
    "$APP_DIR/scripts/networkhawk-firewall" "$HELPER"

sudo install -o root -g root -m 755 \
    "$APP_DIR/scripts/restore-blocks.py" "$RESTORE"

echo
echo "===== CONFIGURING RESTRICTED SUDO ACCESS ====="
SUDO_TMP="$(mktemp)"
trap 'rm -f "$SUDO_TMP"' EXIT

cat > "$SUDO_TMP" <<EOF
$TARGET_USER ALL=(root) NOPASSWD: $HELPER init
$TARGET_USER ALL=(root) NOPASSWD: $HELPER status
$TARGET_USER ALL=(root) NOPASSWD: $HELPER list
$TARGET_USER ALL=(root) NOPASSWD: $HELPER block *
$TARGET_USER ALL=(root) NOPASSWD: $HELPER unblock *
EOF

sudo install -o root -g root -m 440 "$SUDO_TMP" "$SUDOERS"
sudo visudo -cf "$SUDOERS"

echo
echo "===== CONFIGURING FIREWALL RESTORATION SERVICE ====="
SERVICE_TMP="$(mktemp)"

cat > "$SERVICE_TMP" <<EOF
[Unit]
Description=NetworkHawk Firewall Initialization and Block Restoration
Wants=network-online.target
After=local-fs.target network-online.target
Before=multi-user.target

[Service]
Type=oneshot
ExecStartPre=$HELPER init
ExecStart=$RESTORE $TARGET_HOME/.local/share/networkhawk/networkhawk_security.db
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

sudo install -o root -g root -m 644 "$SERVICE_TMP" "$SERVICE"
rm -f "$SERVICE_TMP"

echo
echo "===== CONFIGURING PACKET CAPTURE ACCESS ====="
if getent group wireshark >/dev/null; then
    if ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx wireshark; then
        sudo usermod -aG wireshark "$TARGET_USER"
        echo "Added $TARGET_USER to wireshark group."
    else
        echo "$TARGET_USER is already in the wireshark group."
    fi
else
    echo "WARNING: wireshark group not found. Live capture may need manual setup."
fi

echo
echo "===== CREATING LAUNCHER ====="
LAUNCHER_TMP="$(mktemp)"

cat > "$LAUNCHER_TMP" <<'EOF'
#!/bin/bash
exec /opt/NetworkHawk/.venv/bin/streamlit run \
    /opt/NetworkHawk/app.py \
    --server.address 127.0.0.1 \
    --browser.gatherUsageStats false
EOF

sudo install -o root -g root -m 755 \
    "$LAUNCHER_TMP" /usr/local/bin/networkhawk
rm -f "$LAUNCHER_TMP"

echo
echo "===== CREATING DESKTOP SHORTCUT ====="
DESKTOP_DIR="$TARGET_HOME/.local/share/applications"
mkdir -p "$DESKTOP_DIR"

cat > "$DESKTOP_DIR/networkhawk.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=NetworkHawk
Comment=Network Security Operations Dashboard
Exec=/usr/local/bin/networkhawk
Terminal=true
Categories=Security;Network;
EOF

chmod 644 "$DESKTOP_DIR/networkhawk.desktop"

echo
echo "===== INITIALIZING FIREWALL ====="
sudo "$HELPER" init

echo
echo "===== ENABLING RESTORATION SERVICE ====="
sudo systemctl daemon-reload
sudo systemctl enable networkhawk-firewall.service

echo
echo "===== INSTALLATION COMPLETE ====="
echo "Application: $APP_DIR"
echo "Launcher:    networkhawk"
echo "Dashboard:   http://127.0.0.1:8501"
echo "Database:    $TARGET_HOME/.local/share/networkhawk/networkhawk_security.db"
echo
echo "If your account was added to the wireshark group, log out and back in."
echo "Start NetworkHawk with: networkhawk"
