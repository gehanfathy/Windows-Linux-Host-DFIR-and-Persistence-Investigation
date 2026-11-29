# Dashboard v2 — Professional Layout, Charts and PDF Export

The Streamlit dashboard (`app/dashboard/app.py`) was upgraded from a plain
table view to an analyst-friendly investigation view.

## What is new

| Feature | Where | Notes |
|---|---|---|
| KPI cards | Top of the page | Total / Windows / Linux / High-Critical / filtered events. |
| Platform donut + severity bar | `Overview` tab | Consistent colors: Windows blue `#0078D4`, Linux amber `#E8A317`; severity green → red. |
| Events timeline | `Overview` tab | Per-hour for the last 48 h, otherwise per-day. |
| Top event types / hosts | `Overview` tab | Horizontal bars, top 8. |
| Sidebar filters | Sidebar | Platform, severity and free-text search across message / source / host / event id. All tabs and the PDF respect them. |
| Findings section | `Potential Findings` tab | KPIs, severity donut, per-rule bar, full table, raw JSON details. Still flagged as `unverified` analyst-review output. |
| IOC section | `IOCs` tab | Count, type / confidence charts, full table. |
| PDF evidence report | `Events` tab | One-click `fpdf2` export: summary, filters used, all findings, all IOCs and the filtered event list (paginated, landscape A4, page numbers). |

## New dependencies

```
plotly
fpdf2
```

Install with:

```
pip install plotly fpdf2
```

(or `pip install -r requirements.txt`).

## Running

1. Start the API: `uvicorn app.api.main:app --reload`
2. Start the dashboard: `streamlit run app/dashboard/app.py`

`DFIR_API_URL` can still override the backend URL (default
`http://127.0.0.1:8000`).

## Evidence handling notes

- The PDF export contains exactly what the database contains — sanitized
  sample data in this repository, or locally collected evidence on a lab
  machine. Real evidence files stay in the gitignored `output/` folder;
  only documents and code are pushed to GitHub.
- The report header always states that findings are unverified detection
  output requiring analyst review.
