import streamlit as st
import pandas as pd
import subprocess
import re

from database import initialize_database, get_connection
from admin_security import (
    admin_exists,
    create_admin,
    authenticate_admin,
    log_admin_action
)

st.set_page_config(
    page_title="NetworkHawk | SOC",
    page_icon="🦅",
    layout="wide",
    initial_sidebar_state="expanded"
)

from ui_theme import apply_theme
apply_theme()


initialize_database()

st.markdown("""
<style>
.stApp {
    background: #080f1c;
    color: #e5edf7;
}
[data-testid="stSidebarNav"] { display: none; }
[data-testid="stSidebar"] {
    background: #0d1727;
    border-right: 1px solid #1d3048;
}
.block-container {
    padding-top: 2rem;
    max-width: 1500px;
}
h1, h2, h3 {
    color: #edf5ff !important;
}
[data-testid="stMetric"] {
    background: linear-gradient(145deg,#14243a,#101c2e);
    border: 1px solid #263c57;
    padding: 18px;
    border-radius: 12px;
}
[data-testid="stMetricLabel"] {
    color: #9bb0c9;
}
[data-testid="stMetricValue"] {
    color: #f1f7ff;
    font-size: 1.45rem;
    overflow-wrap: anywhere;
}
hr {
    border-color: #26364b;
}
.stButton button, .stFormSubmitButton button {
    border-radius: 8px;
    font-weight: 600;
}
</style>
""", unsafe_allow_html=True)


def dashboard_data():
    with get_connection() as conn:
        total = conn.execute(
            "SELECT COUNT(*) FROM incidents"
        ).fetchone()[0]

        critical = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE UPPER(severity)='CRITICAL'"
        ).fetchone()[0]

        high = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE UPPER(severity)='HIGH'"
        ).fetchone()[0]

        medium = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE UPPER(severity)='MEDIUM'"
        ).fetchone()[0]

        blocked = conn.execute(
            "SELECT COUNT(*) FROM blocked_ips"
        ).fetchone()[0]

        incidents = pd.read_sql_query("""
            SELECT timestamp, source_ip, threat, severity, action
            FROM incidents
            ORDER BY id DESC LIMIT 12
        """, conn)

        severity = pd.read_sql_query("""
            SELECT UPPER(severity) AS severity, COUNT(*) AS total
            FROM incidents
            GROUP BY UPPER(severity)
        """, conn)

        trend = pd.read_sql_query("""
            SELECT DATE(timestamp) AS day, COUNT(*) AS incidents
            FROM incidents
            WHERE timestamp >= datetime('now', '-6 days')
            GROUP BY DATE(timestamp)
            ORDER BY day
        """, conn)

        setting = conn.execute(
            "SELECT value FROM settings WHERE key='auto_block_enabled'"
        ).fetchone()

    return {
        "total": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "blocked": blocked,
        "incidents": incidents,
        "severity": severity,
        "trend": trend,
        "ips": bool(setting and setting["value"] == "1")
    }


def firewall_status():
    helper = "/usr/local/sbin/networkhawk-firewall"

    try:
        status = subprocess.run(
            ["sudo", "-n", helper, "status"],
            capture_output=True, text=True, timeout=10
        )
        listing = subprocess.run(
            ["sudo", "-n", helper, "list"],
            capture_output=True, text=True, timeout=10
        )

        if status.returncode != 0 or listing.returncode != 0:
            return "Unavailable", None

        blocks = re.findall(
            r"([0-9a-fA-F:.]+)\s+timeout\s+",
            listing.stdout
        )
        return "ONLINE", len(blocks)

    except Exception:
        return "Unavailable", None


def show_login():
    st.markdown("# 🦅 NetworkHawk")
    st.caption("SECURITY OPERATIONS CENTER | ADMINISTRATOR ACCESS")
    st.divider()

    if not admin_exists():
        st.subheader("Initialize Administrator")

        with st.form("register_admin"):
            username = st.text_input("Administrator username")
            password = st.text_input("Password", type="password")
            confirm = st.text_input("Confirm password", type="password")
            submitted = st.form_submit_button(
                "Create Administrator",
                use_container_width=True
            )

        if submitted:
            if password != confirm:
                st.error("Passwords do not match.")
            else:
                success, message = create_admin(username, password)
                if success:
                    st.success(message)
                    st.rerun()
                else:
                    st.error(message)

    else:
        st.subheader("Administrator Login")

        with st.form("admin_login"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button(
                "Secure Login",
                use_container_width=True
            )

        if submitted:
            admin = authenticate_admin(username, password)
            if admin:
                st.session_state["admin"] = admin
                log_admin_action(username, "LOGIN", "Administrator login")
                st.rerun()
            else:
                st.error("Invalid username or password.")


def show_dashboard():
    admin = st.session_state["admin"]
    data = dashboard_data()
    fw_status, live_blocks = firewall_status()

    with st.sidebar:
        st.markdown("# 🦅 NetworkHawk")
        st.caption("SOC PLATFORM")
        st.divider()

        st.markdown("**MAIN MENU**")
        st.page_link("app.py", label="SOC Dashboard", icon="📊")
        st.page_link("pages/01_PCAP_Analyzer.py", label="PCAP Analyzer", icon="📁")
        st.page_link("pages/02_Live_Monitor.py", label="Live Monitor", icon="📡")
        st.page_link("pages/03_Threat_Detection.py", label="Threat Detection", icon="🛡️")
        st.page_link("pages/04_Firewall_Manager.py", label="Firewall Manager", icon="🔥")

        st.divider()
        st.caption("ADMINISTRATOR")
        st.write(f"👤 {admin['username']}")

        if st.button("Logout", use_container_width=True):
            log_admin_action(admin["username"], "LOGOUT")
            del st.session_state["admin"]
            st.rerun()

    st.markdown("# Security Operations Center")
    st.caption("Centralized network visibility • Threat intelligence • Intrusion prevention")

    col1, col2, col3 = st.columns([2, 1, 1])
    with col1:
        st.markdown("### NetworkHawk Security Overview")
        st.caption("Incident and firewall information from your local security database.")
    with col2:
        st.metric("Firewall", fw_status)
    with col3:
        st.metric("Automatic IPS", "ON" if data["ips"] else "OFF")

    st.divider()

    a, b, c, d = st.columns(4)
    a.metric("Total Incidents", data["total"])
    b.metric("Critical Threats", data["critical"])
    c.metric("High Threats", data["high"])
    d.metric("Blocked IP Records", data["blocked"])

    a, b, c = st.columns(3)
    a.metric("Medium Threats", data["medium"])
    b.metric(
        "Live Firewall Blocks",
        live_blocks if live_blocks is not None else "Unavailable"
    )
    c.metric("Administrator", admin["username"])

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Threat Severity Distribution")
        if data["severity"].empty:
            st.info("No incident severity data available yet.")
        else:
            st.bar_chart(
                data["severity"].set_index("severity"),
                y="total",
                color="#26a6d2"
            )

    with right:
        st.subheader("Incident Activity — Last 7 Days")
        if data["trend"].empty:
            st.info("No incidents recorded during this period.")
        else:
            st.line_chart(
                data["trend"].set_index("day"),
                y="incidents",
                color="#26a6d2"
            )

    st.divider()
    st.subheader("Recent Security Incidents")

    if data["incidents"].empty:
        st.info("No security incidents recorded yet. Run a threat scan to populate this table.")
    else:
        st.dataframe(
            data["incidents"],
            use_container_width=True,
            hide_index=True
        )

    st.divider()
    st.subheader("Platform Status")

    s1, s2, s3 = st.columns(3)
    s1.success("Application authenticated")
    s2.success("SQLite database connected")

    if fw_status == "ONLINE":
        s3.success("Firewall responding")
    else:
        s3.warning("Firewall status unavailable")

    st.caption("NetworkHawk | Defensive Network Security Monitoring Platform")


if "admin" not in st.session_state:
    show_login()
else:
    show_dashboard()
