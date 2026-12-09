
from pathlib import Path
from io import BytesIO

import pandas as pd
import plotly.express as px
import streamlit as st


# =====================================================
# 1. PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="SOC Login Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =====================================================
# 2. CUSTOM CSS
# =====================================================

st.markdown("""
<style>

/* Main application */
.stApp {
    background-color: #0B1220;
    color: #E5E7EB;
}

/* Main content */
[data-testid="stMain"] {
    background-color: #0B1220;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background-color: #131F33;
}

[data-testid="stSidebar"] * {
    color: #F1F5F9 !important;
}

/* Main headings */
h1, h2, h3, h4 {
    color: #F8FAFC !important;
}

/* Paragraphs and captions */
.stApp p,
.stApp label,
.stApp .stMarkdown,
[data-testid="stCaptionContainer"] {
    color: #CBD5E1;
}

/* Metric cards */
[data-testid="stMetric"] {
    background-color: #131F33;
    border: 1px solid #263650;
    padding: 18px;
    border-radius: 12px;
}

[data-testid="stMetricLabel"] {
    color: #CBD5E1 !important;
}

[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
}

/* File uploader */
[data-testid="stFileUploader"] {
    background-color: #1C2B42;
    border: 1px solid #354966;
    border-radius: 12px;
    padding: 12px;
}

[data-testid="stFileUploader"] section {
    background-color: #1C2B42;
}

[data-testid="stFileUploader"] button {
    background-color: #2563EB !important;
    color: #FFFFFF !important;
    border: none;
}

/* Input fields */
.stTextInput input {
    background-color: #1E293B !important;
    color: #FFFFFF !important;
    border: 1px solid #475569 !important;
}

/* Select boxes */
[data-baseweb="select"] {
    background-color: #1E293B !important;
    color: #FFFFFF !important;
}

/* Buttons */
.stButton button,
.stDownloadButton button {
    background-color: #2563EB !important;
    color: #FFFFFF !important;
    border: 1px solid #3B82F6 !important;
    border-radius: 8px;
    font-weight: 600;
}

/* Buttons hover */
.stButton button:hover,
.stDownloadButton button:hover {
    background-color: #1D4ED8 !important;
    border-color: #60A5FA !important;
}

/* Tables */
[data-testid="stDataFrame"] {
    border: 1px solid #263650;
    border-radius: 10px;
}

/* Dividers */
hr {
    border-color: #334155;
}

/* Info and warning messages */
[data-testid="stAlert"] {
    border-radius: 10px;
}

/* Remove Streamlit top header */
header[data-testid="stHeader"] {
    display: none;
}

/* Remove top whitespace */
.stAppViewBlockContainer {
    padding-top: 0rem !important;
}

/* Adjust dashboard content spacing */
.block-container {
    padding-top: 0rem !important;
    margin-top: 0rem !important;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# 3. DASHBOARD HEADER
# =====================================================

st.title("🛡️ SOC Login Monitor")

st.caption(
    "SSH Authentication Log Analysis | "
    "Failed Login Detection Dashboard"
)

st.divider()


# =====================================================
# 4. FILE UPLOAD
# =====================================================

default_file = Path("results/suspicious_events.csv")

uploaded = st.sidebar.file_uploader(
    "Upload suspicious_events.csv",
    type=["csv"],
    help="Upload your Python-generated authentication report."
)

st.sidebar.divider()

st.sidebar.markdown("### 🛡️ Security Monitor")

st.sidebar.caption(
    "Analyze failed SSH authentication attempts "
    "and investigate suspicious source IP addresses."
)


# =====================================================
# 5. LOAD CSV DATA
# =====================================================

@st.cache_data
def load_csv(file_bytes=None, last_modified=None):

    if file_bytes is not None:
        return pd.read_csv(BytesIO(file_bytes))

    return pd.read_csv(default_file)


try:

    if uploaded is not None:

        df = load_csv(uploaded.getvalue())
        source = uploaded.name

    elif default_file.exists():

        df = load_csv(
            last_modified=default_file.stat().st_mtime
        )

        source = str(default_file)

    else:

        st.warning(
            "No report found. Run python main.py first "
            "or upload suspicious_events.csv."
        )

        st.code(
            "python main.py\nstreamlit run app.py",
            language="bash"
        )

        st.stop()


except Exception as exc:

    st.error(f"Unable to load CSV file: {exc}")
    st.stop()


# =====================================================
# 6. VALIDATE CSV COLUMNS
# =====================================================

required_columns = {
    "username",
    "ip_address",
    "event"
}

if not required_columns.issubset(df.columns):

    st.error(
        "Invalid CSV format. Required columns: "
        "username, ip_address, event."
    )

    st.stop()


# =====================================================
# 7. CLEAN DATA
# =====================================================

df = df.dropna(subset=["ip_address"]).copy()

df["username"] = (
    df["username"]
    .fillna("unknown")
    .astype(str)
)

df["ip_address"] = (
    df["ip_address"]
    .astype(str)
)

df["event"] = (
    df["event"]
    .fillna("Failed Login")
    .astype(str)
)


# =====================================================
# 8. SECURITY ANALYSIS
# =====================================================

ip_counts = (
    df.groupby("ip_address")
    .size()
    .sort_values(ascending=False)
)

user_counts = (
    df.groupby("username")
    .size()
    .sort_values(ascending=False)
)


# =====================================================
# 9. SEVERITY CLASSIFICATION
# =====================================================

def severity(count):

    if count >= 10:
        return "High"

    elif count >= 5:
        return "Medium"

    else:
        return "Low"


summary = (
    ip_counts
    .rename("attempts")
    .reset_index()
)

summary["severity"] = (
    summary["attempts"]
    .apply(severity)
)


# =====================================================
# 10. SECURITY METRICS
# =====================================================

total_events = len(df)

unique_ips = df["ip_address"].nunique()

unique_users = df["username"].nunique()

high_ips = int(
    (summary["severity"] == "High").sum()
)

medium_ips = int(
    (summary["severity"] == "Medium").sum()
)

low_ips = int(
    (summary["severity"] == "Low").sum()
)


# =====================================================
# 11. METRIC CARDS
# =====================================================

st.subheader("Security Overview")

m1, m2, m3, m4 = st.columns(4)

m1.metric(
    "Failed Login Events",
    f"{total_events:,}"
)

m2.metric(
    "Unique Source IPs",
    f"{unique_ips:,}"
)

m3.metric(
    "Targeted Usernames",
    f"{unique_users:,}"
)

m4.metric(
    "High Severity IPs",
    f"{high_ips:,}"
)


# =====================================================
# 12. SEVERITY SUMMARY
# =====================================================

st.divider()

st.subheader("Threat Severity Overview")

c1, c2, c3 = st.columns(3)

c1.metric("🔴 High", high_ips)

c2.metric("🟡 Medium", medium_ips)

c3.metric("🟢 Low", low_ips)


# =====================================================
# 13. CHART CONFIGURATION
# =====================================================

def style_chart(fig):

    fig.update_layout(

        paper_bgcolor="rgba(0,0,0,0)",

        plot_bgcolor="rgba(0,0,0,0)",

        font=dict(
            color="#E5E7EB",
            size=14
        ),

        title_font=dict(
            color="#FFFFFF",
            size=18
        ),

        xaxis=dict(
            title_font=dict(
                color="#CBD5E1",
                size=14
            ),
            tickfont=dict(
                color="#E5E7EB",
                size=12
            ),
            gridcolor="#263650",
            zerolinecolor="#475569"
        ),

        yaxis=dict(
            title_font=dict(
                color="#CBD5E1",
                size=14
            ),
            tickfont=dict(
                color="#E5E7EB",
                size=12
            ),
            gridcolor="#263650",
            zerolinecolor="#475569"
        ),

        legend=dict(
            font=dict(
                color="#E5E7EB",
                size=13
            ),
            bgcolor="rgba(19,31,51,0.8)"
        ),

        margin=dict(
            l=20,
            r=20,
            t=40,
            b=40
        )
    )

    return fig


# =====================================================
# 14. CHARTS
# =====================================================

left, right = st.columns(2)


# Failed login attempts by IP

with left:

    st.subheader("Failed Attempts by Source IP")

    ip_chart = summary.head(10)

    if not ip_chart.empty:

        fig = px.bar(

            ip_chart,

            x="ip_address",

            y="attempts",

            color="severity",

            color_discrete_map={

                "Low": "#2DD4BF",

                "Medium": "#FBBF24",

                "High": "#FB7185"

            },

            labels={

                "ip_address": "Source IP",

                "attempts": "Failed Attempts",

                "severity": "Severity"

            },

            template="plotly_dark"

        )

        fig.update_traces(
            texttemplate="%{y}",
            textposition="outside",
            textfont=dict(
                color="#FFFFFF",
                size=13
            )
        )

        fig = style_chart(fig)

        st.plotly_chart(
            fig,
            use_container_width=True,
            theme=None
        )

    else:

        st.info("No failed login events found.")


# Most targeted usernames

with right:

    st.subheader("Most Targeted Usernames")

    user_chart = (

        user_counts
        .head(10)
        .rename_axis("username")
        .reset_index(name="attempts")

    )

    if not user_chart.empty:

        fig = px.bar(

            user_chart,

            x="username",

            y="attempts",

            color_discrete_sequence=["#60A5FA"],

            labels={

                "username": "Username",

                "attempts": "Failed Attempts"

            },

            template="plotly_dark"

        )

        fig.update_traces(
            texttemplate="%{y}",
            textposition="outside",
            textfont=dict(
                color="#FFFFFF",
                size=13
            )
        )

        fig = style_chart(fig)

        st.plotly_chart(
            fig,
            use_container_width=True,
            theme=None
        )

    else:

        st.info("No usernames found.")


# =====================================================
# 15. SOURCE IP INVESTIGATION
# =====================================================

st.divider()

st.subheader("🔍 Source IP Investigation")

st.caption(
    "Severity thresholds: Low = 1–4, "
    "Medium = 5–9, High = 10+ failed attempts. "
    "These are demonstration thresholds, not "
    "confirmed threat verdicts."
)


severity_filter = st.multiselect(

    "Filter by Severity",

    options=[
        "High",
        "Medium",
        "Low"
    ],

    default=[
        "High",
        "Medium",
        "Low"
    ]

)


filtered = summary[
    summary["severity"].isin(severity_filter)
]


st.dataframe(
    filtered.sort_values(
        "attempts",
        ascending=False
    ),
    use_container_width=True,
    hide_index=True
)


# =====================================================
# 16. DOWNLOAD SECURITY REPORT
# =====================================================

st.download_button(

    label="⬇️ Download Security Report (CSV)",

    data=filtered.to_csv(
        index=False
    ).encode("utf-8"),

    file_name="suspicious_ip_report.csv",

    mime="text/csv",

    type="primary",

    use_container_width=True

)


# =====================================================
# 17. RAW LOGIN EVENTS
# =====================================================

st.divider()

st.subheader("📋 Raw Failed Login Events")


search = st.text_input(

    "Search Username or IP Address",

    placeholder="Example: admin or 192.168.1.10"

)


events = df.copy()


if search:

    mask = (

        events["username"].str.contains(
            search,
            case=False,
            na=False,
            regex=False
        )

        |

        events["ip_address"].str.contains(
            search,
            case=False,
            na=False,
            regex=False
        )

    )

    events = events[mask]

st.dataframe(
    events,
    use_container_width=True,
    hide_index=True
)


# =====================================================
# 18. DOWNLOAD RAW EVENTS
# =====================================================

st.download_button(

    label="⬇️ Download All Login Events (CSV)",

    data=events.to_csv(
        index=False
    ).encode("utf-8"),

    file_name="all_failed_login_events.csv",

    mime="text/csv",

    type="primary",

    use_container_width=True

)


# =====================================================
# 19. FOOTER
# =====================================================

st.divider()

st.caption(

    f"Report Source: {source} | "

    "SOC Login Monitor | "

    "Python Security Analytics Project"

)

st.caption(

    "Note: Failed login attempts are security indicators "
    "for investigation, not proof of malicious activity. "
    "This dashboard does not block IP addresses."

)
