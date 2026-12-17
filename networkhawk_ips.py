import ipaddress
import re
import subprocess
from datetime import datetime, timedelta, timezone

from database import get_connection

HELPER = "/usr/local/sbin/networkhawk-firewall"
BLOCK_SECONDS = 300


def setting_enabled():
    with get_connection() as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'auto_block_enabled'"
        ).fetchone()

    return bool(row and row["value"] == "1")


def live_blocked_ips():
    result = subprocess.run(
        ["sudo", "-n", HELPER, "list"],
        capture_output=True,
        text=True,
        timeout=15
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Cannot read live firewall.")

    found = set()

    for match in re.finditer(
        r"([0-9a-fA-F:.]+)\s+timeout\s+",
        result.stdout
    ):
        try:
            found.add(str(ipaddress.ip_address(match.group(1))))
        except ValueError:
            continue

    return found


def auto_block_critical_findings(findings, username):
    results = []

    if not setting_enabled():
        return [{"status": "disabled", "message": "Automatic IPS is disabled."}]

    for finding in findings:
        if str(finding.get("Severity", "")).upper() != "CRITICAL":
            continue

        raw_ip = finding.get("Source IP", "")

        try:
            address = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            results.append({
                "ip": str(raw_ip),
                "status": "failed",
                "message": "Invalid source IP."
            })
            continue

        try:
            current = live_blocked_ips()

            if address in current:
                results.append({
                    "ip": address,
                    "status": "already_blocked",
                    "message": "IP is already in the live firewall."
                })
                continue

            command = subprocess.run(
                ["sudo", "-n", HELPER, "block", address, str(BLOCK_SECONDS)],
                capture_output=True,
                text=True,
                timeout=20
            )

            if command.returncode != 0:
                raise RuntimeError(
                    command.stderr.strip() or "Firewall rejected the block."
                )

            # Verify the actual kernel blocklist before recording success.
            if address not in live_blocked_ips():
                raise RuntimeError("Firewall verification failed.")

            expiry = (
                datetime.now(timezone.utc)
                + timedelta(seconds=BLOCK_SECONDS)
            ).isoformat()

            reason = (
                f"Automatic IPS: {finding.get('Threat', 'Critical threat')} "
                f"({finding.get('Severity', 'CRITICAL')})"
            )

            with get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO blocked_ips
                        (ip, reason, added_at, expires_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        reason = excluded.reason,
                        added_at = CURRENT_TIMESTAMP,
                        expires_at = excluded.expires_at
                    """,
                    (address, reason, expiry)
                )

                conn.execute(
                    """
                    UPDATE incidents
                    SET action = 'Blocked automatically'
                    WHERE id = (
                        SELECT id FROM incidents
                        WHERE source_ip = ? AND threat = ?
                        ORDER BY id DESC LIMIT 1
                    )
                    """,
                    (address, finding.get("Threat", ""))
                )

                conn.execute(
                    """
                    INSERT INTO audit_logs (username, action, details)
                    VALUES (?, ?, ?)
                    """,
                    (
                        username,
                        "IP_AUTO_BLOCKED",
                        f"{address}; {reason}; Duration: 300 seconds"
                    )
                )

            results.append({
                "ip": address,
                "status": "blocked",
                "message": "Verified in live nftables blocklist for 5 minutes."
            })

        except Exception as error:
            results.append({
                "ip": address,
                "status": "failed",
                "message": str(error)
            })

            try:
                with get_connection() as conn:
                    conn.execute(
                        """
                        INSERT INTO audit_logs (username, action, details)
                        VALUES (?, ?, ?)
                        """,
                        (
                            username,
                            "IP_AUTO_BLOCK_FAILED",
                            f"{address}; {error}"
                        )
                    )
            except Exception:
                pass

    return results
