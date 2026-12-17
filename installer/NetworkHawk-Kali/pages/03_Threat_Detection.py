import shutil
import subprocess
import tempfile
from pathlib import Path
from collections import defaultdict
from datetime import datetime

import streamlit as st
import pandas as pd

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

from database import get_connection
from networkhawk_ips import auto_block_critical_findings

st.set_page_config(
    page_title="Threat Detection | NetworkHawk",
    page_icon="🛡️",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("🛡️ Network Threat Detection")
st.caption("Network traffic analysis, threat identification and incident logging")

if "admin" not in st.session_state:
    st.error("Please log in first.")
    st.stop()

dumpcap = shutil.which("dumpcap")

if not dumpcap:
    st.error("dumpcap is not installed or unavailable.")
    st.stop()


# --------------------------------------------------
# INTERFACE DISCOVERY
# --------------------------------------------------

def get_interfaces():
    result = subprocess.run(
        [dumpcap, "-D"],
        capture_output=True,
        text=True,
        timeout=10
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    interfaces = []

    for line in result.stdout.splitlines():
        parts = line.split(".", 1)
        if len(parts) == 2:
            interfaces.append(parts[1].strip())

    return interfaces


try:
    interfaces = get_interfaces()
except Exception as error:
    st.error(f"Interface discovery failed: {error}")
    st.stop()

if not interfaces:
    st.error("No network interfaces found.")
    st.stop()


# --------------------------------------------------
# THREAT ANALYSIS ENGINE
# --------------------------------------------------

def analyze_capture(pcap_path):
    stats = defaultdict(lambda: {
        "packets": 0,
        "syn": 0,
        "ports": set(),
        "first_seen": None,
        "last_seen": None
    })

    total_packets = 0

    with PcapReader(str(pcap_path)) as reader:
        for packet in reader:
            total_packets += 1

            if packet.haslayer(IP):
                source = packet[IP].src
            elif packet.haslayer(IPv6):
                source = packet[IPv6].src
            else:
                continue

            timestamp = float(packet.time)
            item = stats[source]

            item["packets"] += 1

            if item["first_seen"] is None:
                item["first_seen"] = timestamp

            item["last_seen"] = timestamp

            if packet.haslayer(TCP):
                tcp = packet[TCP]
                item["ports"].add(int(tcp.dport))

                # Count initial SYN packets, excluding SYN-ACK.
                if (int(tcp.flags) & 0x02) and not (int(tcp.flags) & 0x10):
                    item["syn"] += 1

    findings = []

    for source, item in stats.items():
        ports = len(item["ports"])
        syn = item["syn"]
        packets = item["packets"]

        elapsed = max(
            1.0,
            item["last_seen"] - item["first_seen"]
        )

        packet_rate = packets / elapsed

        # TCP port scan
        if ports >= 15 and syn >= 20:
            severity = "CRITICAL" if ports >= 40 else "HIGH"

            findings.append({
                "Source IP": source,
                "Threat": "Possible TCP port scan",
                "Severity": severity,
                "Evidence": f"{ports} destination ports, {syn} SYN packets"
            })

        # SYN flood
        if syn >= 100:
            severity = "CRITICAL" if syn >= 250 else "HIGH"

            findings.append({
                "Source IP": source,
                "Threat": "High TCP SYN rate (possible SYN flood)",
                "Severity": severity,
                "Evidence": f"{syn} initial SYN packets"
            })

        # High packet rate
        if packet_rate >= 250:
            severity = "CRITICAL" if packet_rate >= 500 else "HIGH"

            findings.append({
                "Source IP": source,
                "Threat": "High packet rate",
                "Severity": severity,
                "Evidence": f"{packets} packets, {packet_rate:.1f} packets/sec"
            })

    return total_packets, findings, stats


# --------------------------------------------------
# INCIDENT STORAGE
# --------------------------------------------------

def save_incidents(findings):
    saved = 0
    duplicates = 0

    with get_connection() as conn:
        for finding in findings:

            existing = conn.execute("""
                SELECT id
                FROM incidents
                WHERE source_ip = ?
                  AND threat = ?
                  AND timestamp >= datetime('now', '-5 minutes')
                LIMIT 1
            """, (
                finding["Source IP"],
                finding["Threat"]
            )).fetchone()

            if existing:
                duplicates += 1
                continue

            conn.execute("""
                INSERT INTO incidents
                (source_ip, threat, severity, action)
                VALUES (?, ?, ?, 'Detected')
            """, (
                finding["Source IP"],
                finding["Threat"],
                finding["Severity"]
            ))

            saved += 1

    return saved, duplicates


# --------------------------------------------------
# CAPTURE CONFIGURATION
# --------------------------------------------------

st.subheader("Capture Configuration")

col1, col2 = st.columns(2)

with col1:
    interface = st.selectbox(
        "Network Interface",
        interfaces
    )

with col2:
    duration = st.select_slider(
        "Capture Duration",
        options=[10, 30, 60],
        value=60
    )

st.info(
    "Detection uses observed traffic during the capture. "
    "The 60-second duration provides the intended full observation window."
)

start = st.button(
    "▶ Start Threat Scan",
    type="primary",
    use_container_width=True
)


# --------------------------------------------------
# RUN CAPTURE AND DETECTION
# --------------------------------------------------

if start:
    status = st.empty()

    try:
        if interface not in get_interfaces():
            raise RuntimeError("Selected interface is no longer available.")

        status.info(
            f"Capturing traffic on {interface} for {duration} seconds..."
        )

        with st.spinner("Analyzing network traffic..."):

            with tempfile.TemporaryDirectory(
                prefix="networkhawk_detection_"
            ) as temp_dir:

                capture_path = Path(temp_dir) / "threat_scan.pcapng"

                command = [
                    dumpcap,
                    "-q",
                    "-i", interface,
                    "-a", f"duration:{duration}",
                    "-w", str(capture_path)
                ]

                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=duration + 20
                )

                if result.returncode != 0:
                    raise RuntimeError(
                        result.stderr.strip() or "Packet capture failed."
                    )

                if not capture_path.exists():
                    raise RuntimeError("Capture file was not created.")

                total_packets, findings, stats = analyze_capture(
                    capture_path
                )

        saved, duplicates = save_incidents(findings)

        auto_block_results = auto_block_critical_findings(
            findings,
            st.session_state["admin"]["username"]
        )

        st.session_state["threat_auto_block_results"] = auto_block_results

        st.session_state["threat_findings"] = findings
        st.session_state["threat_packet_count"] = total_packets
        st.session_state["threat_saved"] = saved
        st.session_state["threat_duplicates"] = duplicates
        st.session_state["threat_interface"] = interface

        status.success("Threat scan completed successfully.")

    except subprocess.TimeoutExpired:
        status.error("Capture timed out.")

    except Exception as error:
        status.error(f"Threat scan failed: {error}")


# --------------------------------------------------
# SCAN RESULTS
# --------------------------------------------------

if "threat_findings" in st.session_state:

    findings = st.session_state["threat_findings"]

    st.divider()
    st.subheader("Threat Scan Results")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Packets Analyzed",
        f"{st.session_state['threat_packet_count']:,}"
    )

    c2.metric("Threats Detected", len(findings))

    c3.metric(
        "New Incidents Saved",
        st.session_state["threat_saved"]
    )

    c4.metric(
        "Recent Duplicates",
        st.session_state["threat_duplicates"]
    )

    auto_results = st.session_state.get("threat_auto_block_results", [])

    if any(item.get("status") == "blocked" for item in auto_results):
        st.success("Automatic IPS successfully verified one or more firewall blocks.")

    for item in auto_results:
        status = item.get("status")
        message = item.get("message", "")

        if status == "blocked":
            st.success(f"{item['ip']}: {message}")
        elif status == "failed":
            st.error(f"{item['ip']}: {message}")
        elif status == "already_blocked":
            st.info(f"{item['ip']}: {message}")
        elif status == "disabled":
            st.info(message)


    if findings:
        st.warning("Potential security threats detected.")

        df = pd.DataFrame(findings)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Threat Report (CSV)",
            df.to_csv(index=False).encode("utf-8"),
            file_name="networkhawk_threat_report.csv",
            mime="text/csv"
        )

    else:
        st.success(
            "No threats matched the current detection thresholds."
        )


# --------------------------------------------------
# INCIDENT HISTORY
# --------------------------------------------------

st.divider()
st.subheader("Recent Security Incidents")

with get_connection() as conn:
    history = pd.read_sql_query("""
        SELECT id, timestamp, source_ip, threat, severity, action
        FROM incidents
        ORDER BY id DESC
        LIMIT 100
    """, conn)

if history.empty:
    st.info("No security incidents have been recorded yet.")
else:
    st.dataframe(
        history,
        use_container_width=True,
        hide_index=True
    )
