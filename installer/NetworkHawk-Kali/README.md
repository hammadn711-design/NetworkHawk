# NetworkHawk – Kali Linux Installer

NetworkHawk is a lightweight, web-based Security Operations Center (SOC)
tool for Kali Linux.

## Requirements

- Kali Linux
- Internet connection during installation
- sudo privileges
- Python 3
- Recommended: 2 GB RAM or more

## Installation

1. Extract the NetworkHawk-Kali folder.
2. Open a terminal inside the extracted folder.
3. Run:

   chmod +x install.sh
   ./install.sh

4. If prompted, enter your Kali password.
5. If your account was added to the wireshark group, log out and
   log back in.

## Start NetworkHawk

Run:

   networkhawk

Open the dashboard:

   http://127.0.0.1:8501

## Uninstallation

Run from the extracted package folder:

   chmod +x uninstall.sh
   ./uninstall.sh

The uninstaller preserves the user's database and security history.

## Security notes

- Run NetworkHawk as a normal user, never as root.
- The installer configures a restricted sudo rule for the firewall helper.
- Firewall changes can affect network connectivity.
- Test in a Kali Linux virtual machine before using on a primary machine.
- Review firewall configuration before enabling automatic blocking.
- Keep a backup of important data.

## Testing status

This is a testing release. Installation and uninstallation should be
validated on a separate Kali Linux VM before wider distribution.

## Project

NetworkHawk – Kali Linux Edition
