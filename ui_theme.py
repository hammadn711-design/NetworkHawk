import streamlit as st

def apply_theme():
    st.markdown("""
    <style>
    .stApp {
        background: #080f1c;
        color: #e5edf7;
    }

    [data-testid="stHeader"] {
        background: rgba(8,15,28,0.95);
    }

    [data-testid="stSidebar"] {
        background: #0d1727;
        border-right: 1px solid #20334b;
    }

    [data-testid="stSidebar"] * {
        color: #d8e5f5;
    }

    .block-container {
        max-width: 1500px;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    h1, h2, h3, h4 {
        color: #edf5ff !important;
        font-weight: 650 !important;
    }

    p, label, .stCaption {
        color: #a9bad0;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(145deg,#172a42,#101d30);
        border: 1px solid #2a405c;
        padding: 18px;
        border-radius: 13px;
    }

    [data-testid="stMetricLabel"] {
        color: #a9bad0;
    }

    [data-testid="stMetricValue"] {
        color: #f2f7ff;
        font-size: 1.7rem;
        overflow-wrap: anywhere;
    }

    [data-testid="stMetricDelta"] {
        font-size: 0.85rem;
    }

    [data-testid="stDataFrame"],
    [data-testid="stTable"] {
        border: 1px solid #263b55;
        border-radius: 10px;
        overflow: hidden;
    }

    [data-testid="stVerticalBlockBorderWrapper"] {
        background: #101d30;
        border-color: #263b55;
        border-radius: 12px;
    }

    .stButton button,
    .stFormSubmitButton button {
        background: #126b9c;
        color: white;
        border: 1px solid #278bbd;
        border-radius: 8px;
        font-weight: 600;
    }

    .stButton button:hover,
    .stFormSubmitButton button:hover {
        background: #1685bb;
        border-color: #49b6e7;
        color: white;
    }

    input, textarea {
        background: #101d30 !important;
        color: #edf5ff !important;
    }

    [data-baseweb="select"] > div {
        background: #101d30;
        border-color: #304761;
    }

    [data-testid="stTabs"] button {
        color: #a9bad0;
    }

    [data-testid="stAlert"] {
        border-radius: 9px;
    }

    hr {
        border-color: #263b55;
    }

    code {
        color: #73d6ff;
    }
    </style>
    """, unsafe_allow_html=True)
