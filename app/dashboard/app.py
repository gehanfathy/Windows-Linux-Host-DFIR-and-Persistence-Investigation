"""DFIR Investigation Dashboard — v2 (professional layout, charts, PDF export).

Data source: the FastAPI backend (default http://127.0.0.1:8000).

Run from the repository root:

    streamlit run app/dashboard/app.py

New in v2:
    - KPI cards, donut / bar / timeline charts (plotly)
    - Sidebar filters (platform, severity, free-text search)
    - Findings and IOC sections with their own charts
    - One-click PDF evidence report (fpdf2) of the filtered events
      plus all findings and IOCs
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import pandas as pd
import plotly.express as px
import streamlit as st
from fpdf import FPDF
from fpdf.fonts import FontFace


API_URL = os.getenv(
    "DFIR_API_URL",
    "http://127.0.0.1:8000",
)

PLATFORM_COLORS = {"windows": "#0078D4", "linux": "#E8A317"}
SEVERITY_COLORS = {
    "low": "#2E9E5B",
    "medium": "#E8B23A",
    "high": "#E06C2A",
    "critical": "#C0392B",
}
SEVERITY_ORDER = ["low", "medium", "high", "critical"]

ACCENT = "#0B1F3A"  # dark navy used for the report and header band


# ---------------------------------------------------------------------------
# data access
# ---------------------------------------------------------------------------

def fetch_json(path: str) -> list[dict]:
    """Fetch a JSON list from the FastAPI backend."""
    request = Request(
        f"{API_URL}{path}",
        headers={"Accept": "application/json"},
        method="GET",
    )
    with urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# page setup
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="DFIR Investigation Dashboard",
    page_icon="DFIR",
    layout="wide",
)

st.markdown(
    """<div style="background:linear-gradient(90deg,#0B1F3A 0%,#173F6E 100%);
    padding:1.1rem 1.5rem;border-radius:0.6rem;margin-bottom:1rem;">
    <h1 style="color:#FFFFFF;margin:0;font-size:1.55rem;">
    DFIR Investigation Dashboard</h1>
    <p style="color:#CFE0F5;margin:0.25rem 0 0 0;">
    Windows &amp; Linux Host Investigation Tool</p></div>""",
    unsafe_allow_html=True,
)

st.sidebar.header("Connection")
st.sidebar.write(f"API URL: `{API_URL}`")

st.sidebar.divider()
st.sidebar.header("Event Filters")
platform_choice = st.sidebar.radio("Platform", ["All", "Windows", "Linux"])
severity_choice = st.sidebar.selectbox("Severity", ["All"] + SEVERITY_ORDER)
search_text = st.sidebar.text_input("Search (message / source / host / id)")

st.sidebar.divider()
st.sidebar.caption(
    "All findings are produced by detection rules with status 'unverified' "
    "and require analyst review. They are not a final compromise verdict."
)


# ---------------------------------------------------------------------------
# load data
# ---------------------------------------------------------------------------

try:
    events_raw = fetch_json("/events")
except HTTPError as error:
    st.error(f"FastAPI returned an HTTP error: {error.code}")
    st.stop()
except URLError:
    st.error(
        "Could not connect to FastAPI. Start the API first and verify the "
        "API URL."
    )
    st.stop()

try:
    findings_raw = fetch_json("/findings")
    iocs_raw = fetch_json("/iocs")
except Exception as error:  # noqa: BLE001
    st.warning(f"Findings / IOCs unavailable: {error}")
    findings_raw, iocs_raw = [], []

if not events_raw:
    st.info("No events found. Send events through POST /events first.")
    st.stop()

df = pd.DataFrame(events_raw)
df["ts"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)

findings_df = pd.DataFrame(findings_raw) if findings_raw else pd.DataFrame()
iocs_df = pd.DataFrame(iocs_raw) if iocs_raw else pd.DataFrame()


# ---------------------------------------------------------------------------
# filtering
# ---------------------------------------------------------------------------

filtered = df.copy()

if platform_choice == "Windows":
    filtered = filtered[filtered["platform"] == "windows"]
elif platform_choice == "Linux":
    filtered = filtered[filtered["platform"] == "linux"]

if severity_choice != "All":
    filtered = filtered[filtered["severity"] == severity_choice]

needle = search_text.strip().lower()
if needle:
    mask = (
        filtered["message"].str.lower().str.contains(needle, na=False)
        | filtered["source"].str.lower().str.contains(needle, na=False)
        | filtered["host_id"].str.lower().str.contains(needle, na=False)
        | filtered["event_id"].str.lower().str.contains(needle, na=False)
    )
    filtered = filtered[mask]


# ---------------------------------------------------------------------------
# KPI cards
# ---------------------------------------------------------------------------

total_events = len(df)
windows_events = int((df["platform"] == "windows").sum())
linux_events = int((df["platform"] == "linux").sum())
high_or_critical = int(df["severity"].isin(["high", "critical"]).sum())

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Events", total_events)
col2.metric("Windows Events", windows_events)
col3.metric("Linux Events", linux_events)
col4.metric("High / Critical", high_or_critical)
col5.metric(
    "Filtered Events",
    len(filtered),
    help="Events matching the sidebar filters.",
)

st.divider()


# ---------------------------------------------------------------------------
# chart helpers
# ---------------------------------------------------------------------------

def _layout(fig, height: int = 330):
    fig.update_layout(
        margin=dict(t=28, l=10, r=10, b=10),
        height=height,
        legend_title_text="",
        paper_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def donut_chart(value_counts: pd.Series, color_map: dict | None, title: str):
    frame = value_counts.rename_axis("name").reset_index(name="events")
    fig = px.pie(
        frame,
        names="name",
        values="events",
        hole=0.55,
        color="name",
        color_discrete_map=color_map,
        title=title,
    )
    fig.update_traces(textinfo="value+percent")
    return _layout(fig)


def severity_bar(value_counts: pd.Series, title: str):
    frame = (
        value_counts.reindex(SEVERITY_ORDER)
        .fillna(0)
        .rename_axis("severity")
        .reset_index(name="events")
    )
    fig = px.bar(
        frame,
        x="severity",
        y="events",
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        category_orders={"severity": SEVERITY_ORDER},
        title=title,
    )
    return _layout(fig)


def top_bar(series: pd.Series, title: str, color: str):
    frame = series.value_counts().head(8).rename_axis(series.name).reset_index(
        name="events"
    )
    fig = px.bar(
        frame,
        x="events",
        y=series.name,
        orientation="h",
        color_discrete_sequence=[color],
        title=title,
    )
    fig.update_yaxes(autorange="reversed")
    return _layout(fig)


# ---------------------------------------------------------------------------
# tabs
# ---------------------------------------------------------------------------

tab_overview, tab_events, tab_findings, tab_iocs = st.tabs(
    ["Overview", "Events", "Potential Findings", "IOCs"]
)

with tab_overview:
    left, right = st.columns(2)
    with left:
        st.plotly_chart(
            donut_chart(
                df["platform"].value_counts(),
                PLATFORM_COLORS,
                "Events by Platform",
            )
        )
    with right:
        st.plotly_chart(severity_bar(df["severity"].value_counts(), "Events by Severity"))

    # timeline: per-day if the data covers more than 48 hours, else per-hour
    valid_ts = df.dropna(subset=["ts"])
    if not valid_ts.empty:
        span = valid_ts["ts"].max() - valid_ts["ts"].min()
        freq = "D" if pd.notna(span) and span > pd.Timedelta(days=2) else "h"
        timeline = (
            valid_ts.set_index("ts")
            .sort_index()
            .resample(freq)
            .size()
            .rename_axis("time")
            .reset_index(name="events")
        )
        st.plotly_chart(
            _layout(
                px.area(
                    timeline,
                    x="time",
                    y="events",
                    title="Events Timeline",
                    color_discrete_sequence=["#173F6E"],
                )
            ),
        )

    left, right = st.columns(2)
    with left:
        st.plotly_chart(
            top_bar(df["event_type"], "Top Event Types", "#173F6E")
        )
    with right:
        st.plotly_chart(
            top_bar(df["host_id"], "Top Hosts", "#0078D4")
        )

with tab_events:
    st.caption(
        f"Showing {len(filtered)} of {len(df)} events "
        f"(filters live in the sidebar)."
    )

    visible_columns = [
        "event_id",
        "case_id",
        "host_id",
        "platform",
        "event_type",
        "timestamp",
        "severity",
        "source",
        "evidence_reference",
        "message",
    ]
    existing_columns = [c for c in visible_columns if c in filtered.columns]
    st.dataframe(filtered[existing_columns], hide_index=True)

    if not filtered.empty:
        selected_event_id = st.selectbox(
            "Event Details",
            options=filtered["event_id"].tolist(),
        )
        selected_event = next(
            event
            for event in events_raw
            if event["event_id"] == selected_event_id
        )
        with st.expander("Selected event (raw JSON)", expanded=False):
            st.json(selected_event)


with tab_findings:
    st.caption(
        "All findings are produced by detection rules with status "
        "'unverified' and require analyst review. They are not a final "
        "compromise verdict."
    )
    if findings_df.empty:
        st.info("No findings found. Detection output appears here after POST /findings.")
    else:
        f1, f2, f3 = st.columns(3)
        f1.metric("Total Findings", len(findings_df))
        f2.metric(
            "Unverified",
            int((findings_df["status"] == "unverified").sum()),
        )
        f3.metric(
            "High / Critical",
            int(findings_df["severity"].isin(["high", "critical"]).sum()),
        )

        left, right = st.columns(2)
        with left:
            st.plotly_chart(
                donut_chart(
                    findings_df["severity"].value_counts(),
                    SEVERITY_COLORS,
                    "Findings by Severity",
                )
            )
        with right:
            st.plotly_chart(
                top_bar(findings_df["rule_id"], "Findings by Rule", "#C0392B")
            )

        finding_columns = [
            "finding_id",
            "rule_id",
            "severity",
            "status",
            "host_id",
            "title",
            "evidence_reference",
            "mitre_technique",
        ]
        st.dataframe(
            findings_df[[c for c in finding_columns if c in findings_df.columns]],
            hide_index=True,
        )

        selected_finding_id = st.selectbox(
            "Finding Details",
            options=findings_df["finding_id"].tolist(),
        )
        selected_finding = next(
            finding
            for finding in findings_raw
            if finding["finding_id"] == selected_finding_id
        )
        with st.expander("Selected finding (raw JSON)", expanded=False):
            st.json(selected_finding)

with tab_iocs:
    if iocs_df.empty:
        st.info("No IOCs found. IOC output appears here after POST /iocs.")
    else:
        st.metric("Total IOCs", len(iocs_df))
        left, right = st.columns(2)
        with left:
            st.plotly_chart(
                top_bar(iocs_df["ioc_type"], "IOCs by Type", "#E06C2A")
            )
        with right:
            st.plotly_chart(
                top_bar(iocs_df["confidence"], "IOCs by Confidence", "#E8A317")
            )
        st.dataframe(iocs_df, hide_index=True)


# ---------------------------------------------------------------------------
# PDF evidence report (fpdf2)
# ---------------------------------------------------------------------------

def _s(value) -> str:
    """Latin-1 safe string for the core PDF fonts."""
    return str("" if value is None else value).encode(
        "latin-1", "replace"
    ).decode("latin-1")


def _short(value: object, width: int) -> str:
    text = _s(value)
    return text if len(text) <= width else text[: width - 3] + "..."


class ReportPDF(FPDF):
    """A4 landscape report with page numbers."""

    def footer(self):
        self.set_y(-10)
        self.set_font("helvetica", "I", 8)
        self.set_text_color(130, 130, 130)
        self.cell(
            0,
            8,
            f"DFIR Investigation Report - Page {self.page_no()}/{{nb}}",
            align="C",
        )


def build_pdf_report(
    events_frame: pd.DataFrame,
    findings: pd.DataFrame,
    iocs: pd.DataFrame,
    filter_note: str,
) -> bytes:
    pdf = ReportPDF(orientation="L", unit="mm", format="A4")
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # ---- title band -------------------------------------------------------
    pdf.set_fill_color(11, 31, 58)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("helvetica", "B", 18)
    pdf.cell(0, 14, "DFIR Investigation Report", fill=True,
             new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.set_font("helvetica", "", 9)
    pdf.cell(0, 7, f"Generated {generated}  |  API: {_s(API_URL)}",
             fill=True, new_x="LMARGIN", new_y="NEXT", align="C")
    pdf.ln(4)

    # ---- summary ----------------------------------------------------------
    pdf.set_text_color(30, 30, 30)
    pdf.set_font("helvetica", "B", 12)
    pdf.cell(0, 7, "Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("helvetica", "", 9)
    summary_lines = [
        f"Events in database: {len(df)}   "
        f"(Windows: {windows_events}  |  Linux: {linux_events}  |  "
        f"High/Critical: {high_or_critical})",
        f"Events included in this report: {len(events_frame)}   {filter_note}",
        f"Findings included: {len(findings)}   |   IOCs included: {len(iocs)}",
        "All findings are 'unverified' detection output and require "
        "analyst review before any conclusion.",
    ]
    for line in summary_lines:
        pdf.multi_cell(0, 5, _s(line), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    # reset colors: the title band left a dark fill color active, which
    # would otherwise leak into every table cell below
    pdf.set_fill_color(255, 255, 255)
    pdf.set_text_color(30, 30, 30)

    header_face = FontFace(emphasis="B", color=(255, 255, 255), fill_color=(23, 63, 110))
    severity_faces = {
        "critical": FontFace(emphasis="B", color=(192, 57, 43)),
        "high": FontFace(emphasis="B", color=(224, 108, 42)),
        "medium": FontFace(color=(232, 178, 58)),
        "low": FontFace(color=(46, 158, 91)),
    }

    def render_table(headers: list[str], widths: list[int], rows: list[list[str]],
                     severity_column: int | None = None):
        pdf.set_font("helvetica", "", 8)
        pdf.set_draw_color(180, 180, 180)
        pdf.set_text_color(30, 30, 30)
        pdf.set_fill_color(255, 255, 255)
        with pdf.table(
            col_widths=widths,
            text_align="LEFT",
            line_height=4.6,
            padding=0.6,
            headings_style=header_face,
            repeat_headings=1,
        ) as table:
            head = table.row()
            for header in headers:
                head.cell(header)
            for row in rows:
                data_row = table.row()
                for index, value in enumerate(row):
                    face = None
                    if severity_column is not None and index == severity_column:
                        face = severity_faces.get(value)
                    data_row.cell(value, style=face)

    # ---- findings ----------------------------------------------------------
    if not findings.empty:
        pdf.set_font("helvetica", "B", 12)
        pdf.cell(0, 7, "Potential Findings", new_x="LMARGIN", new_y="NEXT")
        rows = [
            [
                _short(f.get("finding_id"), 20),
                _short(f.get("rule_id"), 16),
                _s(f.get("severity")),
                _s(f.get("status")),
                _short(f.get("host_id"), 16),
                _short(f.get("title"), 46),
                _short(f.get("evidence_reference"), 40),
                _short(f.get("mitre_technique") or "-", 12),
            ]
            for f in findings.to_dict(orient="records")
        ]
        render_table(
            ["Finding ID", "Rule", "Severity", "Status", "Host", "Title",
             "Evidence", "MITRE"],
            [15, 12, 10, 10, 12, 34, 30, 10],
            rows,
            severity_column=2,
        )
        pdf.ln(4)

    # ---- iocs ---------------------------------------------------------------
    if not iocs.empty:
        pdf.set_font("helvetica", "B", 12)
        pdf.cell(0, 7, "Indicators of Compromise", new_x="LMARGIN", new_y="NEXT")
        rows = [
            [
                _short(i.get("ioc_id"), 18),
                _s(i.get("ioc_type")),
                _short(i.get("value"), 36),
                _s(i.get("confidence")),
                _short(i.get("source"), 20),
                _short(i.get("evidence_reference"), 36),
            ]
            for i in iocs.to_dict(orient="records")
        ]
        render_table(
            ["IOC ID", "Type", "Value", "Confidence", "Source", "Evidence"],
            [14, 10, 28, 10, 16, 28],
            rows,
        )
        pdf.ln(4)

    # ---- events ---------------------------------------------------------------
    pdf.set_font("helvetica", "B", 12)
    pdf.cell(0, 7, "Events", new_x="LMARGIN", new_y="NEXT")
    rows = []
    for event in events_frame.to_dict(orient="records"):
        rows.append([
            _short(event.get("event_id"), 20),
            _s(event.get("platform")),
            _short(event.get("event_type"), 22),
            _s(event.get("severity")),
            _s(str(event.get("timestamp", ""))[:19]),
            _short(event.get("source"), 26),
            _short(event.get("message"), 68),
        ])
    render_table(
        ["Event ID", "Platform", "Type", "Severity", "Timestamp", "Source",
         "Message"],
        [16, 9, 14, 9, 12, 17, 46],
        rows,
        severity_column=3,
    )

    return bytes(pdf.output())


filter_parts = []
if platform_choice != "All":
    filter_parts.append(f"platform={platform_choice.lower()}")
if severity_choice != "All":
    filter_parts.append(f"severity={severity_choice}")
if needle:
    filter_parts.append(f"search='{_s(needle)}'")
filter_note = (
    "(filters: " + ", ".join(filter_parts) + ")" if filter_parts
    else "(no filters - all events)"
)

pdf_bytes = build_pdf_report(filtered, findings_df, iocs_df, filter_note)

with tab_events:
    st.download_button(
        "Download events as PDF (filtered)",
        data=pdf_bytes,
        file_name=f"dfir_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.pdf",
        mime="application/pdf",
        help="Exports the filtered events plus all findings and IOCs "
             "as a paginated PDF evidence report.",
    )
