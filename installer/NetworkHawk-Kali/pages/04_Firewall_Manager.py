import ipaddress
import re
import subprocess
from datetime import datetime, timedelta, timezone

import pandas as pd
import streamlit as st

from database import get_connection

st.set_page_config(
    page_title="Firewall Manager | NetworkHawk",
    page_icon="🔥",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


HELPER = "/usr/local/sbin/networkhawk-firewall"


def run_firewall(*args):
    return subprocess.run(
        ["sudo", "-n", HELPER, *args],
        capture_output=True,
        text=True,
        timeout=15
    )


def parse_duration(value):
    total = 0.0
    for number, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|s|m|h|d)", value):
        factor = {
            "ms": 0.001,
            "s": 1,
            "m": 60,
            "h": 3600,
            "d": 86400
        }[unit]
        total += float(number) * factor
    return total


def get_live_blocks():
    result = run_firewall("list")

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not read firewall.")

    blocks = []

    pattern = (
        r"([0-9a-fA-F:.]+)\s+timeout\s+"
        r"([0-9a-zA-Z.]+)\s+expires\s+([0-9a-zA-Z.]+)"
    )

    for match in re.finditer(pattern, result.stdout):
        address, timeout, remaining = match.groups()

        try:
            address = str(ipaddress.ip_address(address))
            seconds = parse_duration(remaining)

            blocks.append({
                "IP Address": address,
                "Family": "IPv4" if ":" not in address else "IPv6",
                "Duration": timeout,
                "Remaining": remaining,
                "Expires At": (
                    datetime.now().astimezone()
                    + timedelta(seconds=seconds)
                ).strftime("%Y-%m-%d %H:%M:%S")
            })
        except ValueError:
            continue

    return blocks


def record_block(ip, reason, expires_at):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO blocked_ips (ip, reason, added_at, expires_at)
            VALUES (?, ?, CURRENT_TIMESTAMP, ?)
            ON CONFLICT(ip) DO UPDATE SET
                reason = excluded.reason,
                added_at = CURRENT_TIMESTAMP,
                expires_at = excluded.expires_at
            """,
            (ip, reason, expires_at)
        )


def record_action(username, action, details):
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (username, action, details)
            VALUES (?, ?, ?)
            """,
            (username, action, details)
        )


def sync_database(blocks):
    active_ips = {item["IP Address"] for item in blocks}

    with get_connection() as conn:
        rows = conn.execute("SELECT ip FROM blocked_ips").fetchall()

        for row in rows:
            if row["ip"] not in active_ips:
                conn.execute(
                    "DELETE FROM blocked_ips WHERE ip = ?",
                    (row["ip"],)
                )


if "admin" not in st.session_state:
    st.error("Administrator login required.")
    st.stop()

admin = st.session_state["admin"]

st.title("🔥 NetworkHawk Firewall Manager")
st.caption("Live nftables enforcement • Manual IP controls • Administrator audit trail")

# --------------------------------------------------
# FIREWALL STATUS
# --------------------------------------------------

try:
    status = run_firewall("status")
    initialized = (
        status.returncode == 0
        and "not initialized" not in status.stdout.lower()
    )
except Exception as error:
    st.error(f"Firewall status check failed: {error}")
    st.stop()

if not initialized:
    st.warning("NetworkHawk firewall is not initialized.")

    if st.button("Initialize NetworkHawk Firewall", type="primary"):
        result = run_firewall("init")

        if result.returncode == 0:
            record_action(
                admin["username"],
                "FIREWALL_INIT",
                "Initialized NetworkHawk nftables firewall"
            )
            st.success("Firewall initialization command completed.")
            st.rerun()
        else:
            st.error(result.stderr.strip() or "Initialization failed.")

    st.stop()

st.success("NetworkHawk nftables firewall is initialized.")

# --------------------------------------------------
# AUTOMATIC INTRUSION PREVENTION
# --------------------------------------------------

st.divider()
st.subheader("Automatic Intrusion Prevention System")

with get_connection() as conn:
    setting = conn.execute(
        "SELECT value FROM settings WHERE key = 'auto_block_enabled'"
    ).fetchone()

auto_enabled = bool(setting and setting["value"] == "1")

with st.form("automatic_ips_settings"):
    enable_ips = st.checkbox(
        "Enable automatic blocking of CRITICAL threats",
        value=auto_enabled
    )

    confirm_ips = st.checkbox(
        "I understand that detected source IPs may be blocked automatically."
    )

    save_ips = st.form_submit_button(
        "Save Automatic IPS Settings",
        use_container_width=True
    )

if save_ips:
    if enable_ips and not confirm_ips:
        st.error("Confirm the automatic blocking warning first.")
    else:
        with get_connection() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value)
                VALUES ('auto_block_enabled', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                ("1" if enable_ips else "0",)
            )

        record_action(
            admin["username"],
            "FIREWALL_AUTO_IPS_ENABLED" if enable_ips
            else "FIREWALL_AUTO_IPS_DISABLED",
            "Automatic IPS setting changed."
        )

        st.success(
            "Automatic IPS enabled." if enable_ips
            else "Automatic IPS disabled."
        )
        st.rerun()

st.caption(
    "Policy: CRITICAL findings only • 5-minute blocks • "
    "live nftables verification • protected networks remain protected."
)


try:
    blocks = get_live_blocks()
except Exception as error:
    st.error(f"Cannot read live firewall blocklist: {error}")
    st.stop()

sync_database(blocks)

col1, col2, col3 = st.columns(3)
col1.metric("Active Firewall Blocks", len(blocks))
col2.metric("IPv4 Blocks", sum(x["Family"] == "IPv4" for x in blocks))
col3.metric("IPv6 Blocks", sum(x["Family"] == "IPv6" for x in blocks))

st.divider()

# --------------------------------------------------
# MANUAL BLOCK
# --------------------------------------------------

st.subheader("Add IP to Firewall Blocklist")

with st.form("block_ip_form"):
    ip_value = st.text_input(
        "IP address",
        placeholder="Example: 203.0.113.25"
    )

    reason = st.text_input(
        "Reason",
        placeholder="Example: Suspicious traffic from threat scan"
    )

    duration = st.selectbox(
        "Block duration",
        options={
            "5 minutes": "300",
            "1 hour": "3600",
            "24 hours": "86400"
        }
    )

    confirm_block = st.checkbox(
        "I confirm that this IP is authorized for blocking."
    )

    submitted = st.form_submit_button(
        "Block IP",
        type="primary",
        use_container_width=True
    )

if submitted:
    try:
        address = str(ipaddress.ip_address(ip_value.strip()))

        if not confirm_block:
            st.error("Confirm the block action first.")
        elif address in {item["IP Address"] for item in blocks}:
            st.warning("This IP is already in the active firewall blocklist.")
        else:
            result = run_firewall("block", address, {
                "300": "300",
                "3600": "3600",
                "86400": "86400"
            }[duration])

            if result.returncode != 0:
                st.error(result.stderr.strip() or "Firewall rejected the block.")
            else:
                updated = get_live_blocks()
                verified = address in {
                    item["IP Address"] for item in updated
                }

                if not verified:
                    st.error("Command completed, but live block verification failed.")
                else:
                    entry = next(
                        item for item in updated
                        if item["IP Address"] == address
                    )

                    expiry = (
                        datetime.now(timezone.utc)
                        + timedelta(seconds=parse_duration(entry["Remaining"]))
                    ).isoformat()

                    record_block(
                        address,
                        reason.strip() or "Manual administrator block",
                        expiry
                    )

                    record_action(
                        admin["username"],
                        "IP_BLOCKED",
                        f"{address}; Reason: {reason.strip() or 'Not specified'}; Duration: {duration}"
                    )

                    st.success(f"Verified: {address} is in the live nftables blocklist.")
                    st.rerun()

    except ValueError:
        st.error("Enter a valid IPv4 or IPv6 address.")
    except Exception as error:
        st.error(f"Block operation failed: {error}")

st.divider()

# --------------------------------------------------
# LIVE BLOCKLIST
# --------------------------------------------------

st.subheader("Active Kernel Firewall Blocklist")

if blocks:
    st.dataframe(
        pd.DataFrame(blocks),
        use_container_width=True,
        hide_index=True
    )

    selected_ip = st.selectbox(
        "Select an IP to unblock",
        options=[item["IP Address"] for item in blocks]
    )

    confirm_unblock = st.checkbox(
        "I confirm that this IP should be removed from the firewall."
    )

    if st.button("Unblock Selected IP", disabled=not confirm_unblock):
        try:
            result = run_firewall("unblock", selected_ip)

            if result.returncode != 0:
                st.error(result.stderr.strip() or "Unblock failed.")
            else:
                updated = get_live_blocks()

                if selected_ip in {
                    item["IP Address"] for item in updated
                }:
                    st.error("Unblock verification failed: IP is still present.")
                else:
                    with get_connection() as conn:
                        conn.execute(
                            "DELETE FROM blocked_ips WHERE ip = ?",
                            (selected_ip,)
                        )

                    record_action(
                        admin["username"],
                        "IP_UNBLOCKED",
                        selected_ip
                    )

                    st.success(f"Verified: {selected_ip} was removed from nftables.")
                    st.rerun()

        except Exception as error:
            st.error(f"Unblock operation failed: {error}")
else:
    st.info("No active IP blocks in the kernel firewall.")

st.divider()

# --------------------------------------------------
# AUDIT HISTORY
# --------------------------------------------------

st.subheader("Firewall Audit History")

with get_connection() as conn:
    history = pd.read_sql_query(
        """
        SELECT timestamp, username, action, details
        FROM audit_logs
        WHERE action LIKE 'FIREWALL_%'
           OR action LIKE 'IP_%'
        ORDER BY id DESC
        LIMIT 50
        """,
        conn
    )

if history.empty:
    st.info("No firewall actions recorded yet.")
else:
    st.dataframe(
        history,
        use_container_width=True,
        hide_index=True
    )

st.caption(
    "NetworkHawk uses nftables for actual kernel-level filtering. "
    "Automatic blocking remains disabled unless separately configured."
)
