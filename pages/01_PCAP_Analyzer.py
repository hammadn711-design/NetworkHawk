import os
import tempfile
from datetime import datetime, timezone

import streamlit as st
import pandas as pd
import plotly.express as px

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Ether
from scapy.utils import PcapReader, PcapNgReader


st.set_page_config(
    page_title="PCAP Analyzer | NetworkHawk",
    page_icon="🦅",
    layout="wide"
)

from ui_theme import apply_theme
apply_theme()


st.title("🦅 PCAP Analyzer")
st.caption("Offline packet inspection and network traffic analysis")

if "admin" not in st.session_state:
    st.error("Please log in through the NetworkHawk dashboard first.")
    st.stop()

MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_PACKETS = 100_000

uploaded_file = st.file_uploader(
    "Upload a packet capture",
    type=["pcap", "pcapng"],
    help="Maximum file size: 50 MB. Analysis is performed locally."
)


def get_packet_info(packet, number):
    source = "Unknown"
    destination = "Unknown"
    protocol = "OTHER"
    source_port = None
    destination_port = None
    tcp_flags = None
    details = ""

    if packet.haslayer(IP):
        layer = packet[IP]
        source = layer.src
        destination = layer.dst
        protocol = "IP"

    elif packet.haslayer(IPv6):
        layer = packet[IPv6]
        source = layer.src
        destination = layer.dst
        protocol = "IPv6"

    elif packet.haslayer(ARP):
        layer = packet[ARP]
        source = layer.psrc
        destination = layer.pdst
        protocol = "ARP"

    elif packet.haslayer(Ether):
        source = packet[Ether].src
        destination = packet[Ether].dst

    if packet.haslayer(TCP):
        layer = packet[TCP]
        protocol = "TCP"
        source_port = layer.sport
        destination_port = layer.dport
        tcp_flags = str(layer.flags)

    elif packet.haslayer(UDP):
        layer = packet[UDP]
        protocol = "UDP"
        source_port = layer.sport
        destination_port = layer.dport

    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    elif packet.haslayer(ARP):
        protocol = "ARP"

    elif packet.haslayer(IP):
        protocol = packet[IP].proto.__str__()

    elif packet.haslayer(IPv6):
        protocol = str(packet[IPv6].nh)

    try:
        timestamp = datetime.fromtimestamp(
            float(packet.time), tz=timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except (ValueError, TypeError, OSError):
        timestamp = "Unknown"

    try:
        size = len(packet)
    except Exception:
        size = 0

    try:
        details = packet.summary()
    except Exception:
        details = "Packet summary unavailable"

    return {
        "No.": number,
        "Timestamp (UTC)": timestamp,
        "Source": source,
        "Destination": destination,
        "Protocol": protocol,
        "Source Port": source_port,
        "Destination Port": destination_port,
        "TCP Flags": tcp_flags,
        "Length": size,
        "Details": details
    }


if uploaded_file:
    file_bytes = uploaded_file.getvalue()

    if len(file_bytes) > MAX_FILE_SIZE:
        st.error("File exceeds the 50 MB upload limit.")
        st.stop()

    st.write(f"**File:** {uploaded_file.name}")
    st.write(f"**Size:** {len(file_bytes) / (1024 * 1024):.2f} MB")

    if st.button("Analyze Capture", type="primary"):
        suffix = ".pcapng" if uploaded_file.name.lower().endswith(".pcapng") else ".pcap"

        temp_path = None
        records = []
        reached_limit = False

        progress = st.progress(0, text="Preparing capture...")

        try:
            with tempfile.NamedTemporaryFile(
                suffix=suffix, delete=False
            ) as temp_file:
                temp_file.write(file_bytes)
                temp_path = temp_file.name

            reader_class = (
                PcapNgReader if suffix == ".pcapng" else PcapReader
            )

            reader = reader_class(temp_path)

            try:
                for number, packet in enumerate(reader, start=1):
                    if number > MAX_PACKETS:
                        reached_limit = True
                        break

                    records.append(get_packet_info(packet, number))

                    if number % 1000 == 0:
                        progress.progress(
                            min(number / MAX_PACKETS, 1.0),
                            text=f"Analyzed {number:,} packets..."
                        )
            finally:
                reader.close()

            progress.progress(1.0, text="Analysis complete.")

            if not records:
                st.warning("No readable packets were found in this capture.")
                st.stop()

            df = pd.DataFrame(records)

            st.session_state["pcap_results"] = df
            st.session_state["pcap_filename"] = uploaded_file.name
            st.session_state["pcap_truncated"] = reached_limit

        except Exception as error:
            st.error(f"Could not analyze this capture: {error}")

        finally:
            if temp_path and os.path.exists(temp_path):
                os.unlink(temp_path)

if "pcap_results" in st.session_state:
    df = st.session_state["pcap_results"]

    st.divider()
    st.subheader("Capture Overview")

    total_packets = len(df)
    total_bytes = int(df["Length"].sum())
    unique_sources = df["Source"].nunique()
    unique_destinations = df["Destination"].nunique()

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Packets Analyzed", f"{total_packets:,}")
    col2.metric("Total Data", f"{total_bytes / 1024:.2f} KB")
    col3.metric("Unique Sources", unique_sources)
    col4.metric("Unique Destinations", unique_destinations)

    if st.session_state.get("pcap_truncated"):
        st.warning(
            f"Analysis stopped at {MAX_PACKETS:,} packets to protect system resources."
        )

    st.divider()
    left, right = st.columns(2)

    with left:
        st.subheader("Protocol Distribution")
        protocol_counts = (
            df["Protocol"].value_counts()
            .rename_axis("Protocol")
            .reset_index(name="Packets")
        )
        fig = px.pie(
            protocol_counts,
            names="Protocol",
            values="Packets",
            hole=0.45
        )
        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Top Source Addresses")
        source_counts = (
            df["Source"].value_counts()
            .head(10)
            .rename_axis("Source IP")
            .reset_index(name="Packets")
        )
        fig = px.bar(
            source_counts,
            x="Source IP",
            y="Packets",
            title="Top 10 Sources"
        )
        st.plotly_chart(fig, use_container_width=True)

    st.divider()
    st.subheader("Packet Inspection")

    protocols = ["All"] + sorted(df["Protocol"].dropna().unique().tolist())
    selected_protocol = st.selectbox("Filter by protocol", protocols)

    filtered_df = df.copy()

    if selected_protocol != "All":
        filtered_df = filtered_df[
            filtered_df["Protocol"] == selected_protocol
        ]

    search_ip = st.text_input("Search source or destination address")

    if search_ip.strip():
        mask = (
            filtered_df["Source"].astype(str).str.contains(
                search_ip.strip(), case=False, regex=False
            )
            |
            filtered_df["Destination"].astype(str).str.contains(
                search_ip.strip(), case=False, regex=False
            )
        )
        filtered_df = filtered_df[mask]

    st.dataframe(
        filtered_df,
        use_container_width=True,
        hide_index=True
    )

    csv_data = filtered_df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download Analyzed Packets (CSV)",
        data=csv_data,
        file_name="networkhawk_packet_analysis.csv",
        mime="text/csv"
    )

    with st.expander("About this analysis"):
        st.write(
            "This module performs offline packet inspection. "
            "It does not transmit packets, change firewall rules, "
            "or automatically block addresses."
        )
        st.write(f"Capture analyzed: {st.session_state['pcap_filename']}")
        st.write(f"Packets displayed: {len(filtered_df):,}")
