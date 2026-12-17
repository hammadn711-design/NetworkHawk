import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import streamlit as st
import pandas as pd
import plotly.express as px

from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

st.set_page_config(
    page_title="Live Monitor | NetworkHawk",
    page_icon="🦅",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("📡 Live Network Monitor")
st.caption("Real-time packet capture powered by restricted dumpcap access")

if "admin" not in st.session_state:
    st.error("Please log in first.")
    st.stop()

# --------------------------------------------------
# DUMPCAP INTERFACE DISCOVERY
# --------------------------------------------------

dumpcap = shutil.which("dumpcap")

if not dumpcap:
    st.error("dumpcap is not installed or not available in PATH.")
    st.stop()


def get_interfaces():
    result = subprocess.run(
        [dumpcap, "-D"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Interface discovery failed.")

    interfaces = []

    for line in result.stdout.splitlines():
        match = re.match(r"^\s*\d+\.\s+(.+?)\s*$", line)
        if match:
            interfaces.append(match.group(1))

    return interfaces


try:
    interfaces = get_interfaces()
except Exception as error:
    st.error(f"Could not detect interfaces: {error}")
    st.stop()

if not interfaces:
    st.error("No network interfaces detected.")
    st.stop()


# --------------------------------------------------
# PACKET PARSING
# --------------------------------------------------

def packet_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    if packet.haslayer(UDP):
        return "UDP"
    if packet.haslayer(ICMP):
        return "ICMP"
    if packet.haslayer(ARP):
        return "ARP"
    if packet.haslayer(IPv6):
        return "IPv6"
    if packet.haslayer(IP):
        return "IP"
    return "OTHER"


def packet_address(packet):
    if packet.haslayer(IP):
        return packet[IP].src, packet[IP].dst

    if packet.haslayer(IPv6):
        return packet[IPv6].src, packet[IPv6].dst

    if packet.haslayer(ARP):
        return packet[ARP].psrc, packet[ARP].pdst

    return "Unknown", "Unknown"


def read_capture(capture_path):
    records = []

    with PcapReader(str(capture_path)) as reader:
        for number, packet in enumerate(reader, 1):
            source, destination = packet_address(packet)

            sport = None
            dport = None
            flags = None

            if packet.haslayer(TCP):
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                flags = str(packet[TCP].flags)

            elif packet.haslayer(UDP):
                sport = packet[UDP].sport
                dport = packet[UDP].dport

            records.append({
                "No.": number,
                "Time": datetime.fromtimestamp(
                    float(packet.time)
                ).strftime("%H:%M:%S.%f")[:-3],
                "Source": source,
                "Destination": destination,
                "Protocol": packet_protocol(packet),
                "Source Port": sport,
                "Destination Port": dport,
                "TCP Flags": flags,
                "Length": len(packet),
                "Summary": packet.summary()
            })

    return pd.DataFrame(records, columns=[
        "No.", "Time", "Source", "Destination", "Protocol",
        "Source Port", "Destination Port", "TCP Flags",
        "Length", "Summary"
    ])


# --------------------------------------------------
# CAPTURE CONFIGURATION
# --------------------------------------------------

with st.sidebar:
    st.subheader("Capture Configuration")

    interface = st.selectbox(
        "Network Interface",
        interfaces
    )

    duration = st.select_slider(
        "Capture Duration",
        options=[5, 10, 15, 20, 30],
        value=10
    )

    start = st.button(
        "▶ Start Capture",
        type="primary",
        use_container_width=True
    )

    st.caption("Captures are temporary and use dumpcap.")
    st.caption("The application does not require root access.")


# --------------------------------------------------
# CAPTURE EXECUTION
# --------------------------------------------------

if start:
    status = st.empty()

    try:
        # Verify the selected interface before capturing.
        if interface not in get_interfaces():
            raise RuntimeError("Selected interface is no longer available.")

        status.info(
            f"Capturing on {interface} for {duration} seconds..."
        )

        with st.spinner("Network capture in progress..."):

            # Temporary private directory; no permanent PCAP is created.
            with tempfile.TemporaryDirectory(
                prefix="networkhawk_live_"
            ) as temp_dir:

                capture_path = Path(temp_dir) / "capture.pcapng"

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
                    timeout=duration + 20,
                    check=False
                )

                if result.returncode != 0:
                    error_message = (
                        result.stderr.strip()
                        or result.stdout.strip()
                        or "dumpcap returned an error."
                    )
                    raise RuntimeError(error_message)

                if not capture_path.exists():
                    raise RuntimeError("Capture file was not created.")

                df = read_capture(capture_path)

        st.session_state["live_capture"] = df
        st.session_state["live_interface"] = interface
        st.session_state["live_duration"] = duration

        status.success(
            f"Capture completed successfully: {len(df):,} packets."
        )

    except subprocess.TimeoutExpired:
        status.error("Capture timed out. Please try again.")

    except PermissionError:
        status.error(
            "dumpcap permission denied. Check your Kali Wireshark group "
            "and dumpcap capabilities. Do not run Streamlit as root."
        )

    except FileNotFoundError:
        status.error("dumpcap could not be found.")

    except Exception as error:
        status.error(f"Capture failed: {error}")


# --------------------------------------------------
# CAPTURE RESULTS
# --------------------------------------------------

if "live_capture" in st.session_state:

    df = st.session_state["live_capture"]

    st.divider()

    st.subheader(
        f"Capture Results — {st.session_state['live_interface']}"
    )

    st.caption(
        f"Capture duration: {st.session_state['live_duration']} seconds"
    )

    total = len(df)
    total_bytes = int(df["Length"].sum())

    unique_ips = len(
        set(df["Source"].tolist() + df["Destination"].tolist())
        - {"Unknown"}
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Packets", f"{total:,}")
    c2.metric("Captured Data", f"{total_bytes / 1024:.2f} KB")
    c3.metric("Unique Addresses", unique_ips)
    c4.metric("Protocols", df["Protocol"].nunique())

    if df.empty:
        st.info(
            "No packets were captured. Try another interface or "
            "generate some network traffic."
        )

    else:
        left, right = st.columns(2)

        with left:
            st.subheader("Protocol Distribution")

            counts = (
                df["Protocol"]
                .value_counts()
                .rename_axis("Protocol")
                .reset_index(name="Packets")
            )

            st.plotly_chart(
                px.pie(
                    counts,
                    names="Protocol",
                    values="Packets",
                    hole=0.4
                ),
                use_container_width=True
            )

        with right:
            st.subheader("Top Source Addresses")

            sources = (
                df["Source"]
                .value_counts()
                .head(10)
                .rename_axis("Source")
                .reset_index(name="Packets")
            )

            st.plotly_chart(
                px.bar(
                    sources,
                    x="Source",
                    y="Packets"
                ),
                use_container_width=True
            )

        st.subheader("Captured Packets")

        selected = st.selectbox(
            "Protocol Filter",
            ["All"] + sorted(df["Protocol"].unique().tolist())
        )

        filtered = (
            df if selected == "All"
            else df[df["Protocol"] == selected]
        )

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Export Capture Results (CSV)",
            filtered.to_csv(index=False).encode("utf-8"),
            file_name="networkhawk_live_capture.csv",
            mime="text/csv"
        )
