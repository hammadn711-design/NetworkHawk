#!/usr/bin/python3
import sqlite3
import subprocess
import sys
import math
from datetime import datetime, timezone
from pathlib import Path

FIREWALL = "/usr/local/sbin/networkhawk-firewall"

def main():
    if len(sys.argv) != 2:
        raise RuntimeError("Usage: restore-blocks.py DATABASE_PATH")

    db_path = Path(sys.argv[1]).expanduser()

    if not db_path.is_file():
        print(f"Database not found; nothing to restore: {db_path}")
        return

    restored = skipped = failed = 0
    now = datetime.now(timezone.utc)

    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        rows = conn.execute(
            "SELECT ip, expires_at FROM blocked_ips"
        ).fetchall()

    for ip, expiry in rows:
        try:
            if not expiry:
                skipped += 1
                continue

            expiry = str(expiry).replace("Z", "+00:00")
            expires_at = datetime.fromisoformat(expiry)

            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)

            remaining = math.floor(
                (expires_at.astimezone(timezone.utc) - now).total_seconds()
            )

            if remaining < 1:
                skipped += 1
                continue

            result = subprocess.run(
                [FIREWALL, "restore", str(ip), str(remaining)],
                capture_output=True,
                text=True
            )

            if result.returncode == 0:
                restored += 1
                print(result.stdout.strip())
            else:
                failed += 1
                print(f"FAILED {ip}: {result.stderr.strip()}")

        except Exception as error:
            failed += 1
            print(f"FAILED {ip}: {error}")

    print(
        f"Restoration complete: {restored} restored, "
        f"{skipped} skipped, {failed} failed."
    )

    if failed:
        sys.exit(1)

if __name__ == "__main__":
    main()
