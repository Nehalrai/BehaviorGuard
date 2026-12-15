"""
Static dashboard generator (alternative to dashboard.py for environments
where running a local Streamlit server is blocked by firewall/network
policy — e.g. corporate machines that silently drop the WebSocket
Streamlit needs to render).

Reads the same data dashboard.py uses (risk_scores.csv + raw session
history) and produces ONE self-contained HTML file with all data embedded
as JSON. No server, no WebSocket, no external dependencies — open it by
double-clicking, works in any browser, works offline.

Provides the same core capabilities as dashboard.py:
  - KPI summary
  - Ranked, filterable, sortable alert queue
  - Per-alert drill-down: component scores + explanation + entity history
  - FP/TP feedback, exportable as a CSV download (since there's no backend
    to persist to — the export IS the persistence mechanism here)

Usage: python dashboard/build_static_dashboard.py
Output: dashboard/dashboard_static.html
"""

import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RISK_SCORES_CSV = ROOT / "data" / "processed" / "risk_scores.csv"
RAW_INFERENCE_CSV = ROOT / "data" / "raw" / "synthetic_data_inference.csv"
OUTPUT_HTML = ROOT / "dashboard" / "dashboard_static.html"

TOP_N_ALERTS = 500          # embed the top N alerts by risk score (this IS the alert queue)
HISTORY_PER_ENTITY = 15     # sessions to embed per entity shown in the queue


def build():
    risk_df = pd.read_csv(RISK_SCORES_CSV)
    raw_df = pd.read_csv(RAW_INFERENCE_CSV)

    n_total = len(risk_df)
    n_suspicious = int((risk_df["cleared"] == False).sum())
    n_flagged = int((risk_df["predicted_anomaly_type"] != "none").sum())
    top1pct_n = max(1, int(n_total * 0.01))

    top_alerts = risk_df.sort_values(
        ["calibrated_risk_score", "raw_ensemble_score"], ascending=[False, False]
    ).head(TOP_N_ALERTS)

    alert_cols = [
        "event_id", "entity_id", "entity_type", "timestamp", "cleared",
        "predicted_anomaly_type", "calibrated_risk_score", "raw_ensemble_score",
        "baseline_anomaly_score", "sequence_anomaly_score", "graph_anomaly_score",
        "classifier_risk", "classifier_confidence", "explanation_text",
    ]
    alerts_json = json.loads(top_alerts[alert_cols].to_json(orient="records"))

    entity_ids = top_alerts["entity_id"].unique().tolist()
    history_cols = ["timestamp", "resource_accessed", "geo_location", "device_fingerprint",
                     "auth_result", "session_duration", "command_sequence"]
    entity_history = {}
    for eid in entity_ids:
        hist = raw_df[raw_df["entity_id"] == eid].sort_values("timestamp", ascending=False).head(HISTORY_PER_ENTITY)
        entity_history[eid] = json.loads(hist[history_cols].to_json(orient="records"))

    kpis = {
        "n_total": n_total,
        "n_suspicious": n_suspicious,
        "pct_suspicious": round(n_suspicious / n_total * 100, 1),
        "n_flagged": n_flagged,
        "top1pct_n": top1pct_n,
    }

    # json.dumps then escape '</' so an embedded string can never prematurely close the <script> tag
    def embed(obj):
        return json.dumps(obj).replace("</", "<\\/")

    html = HTML_TEMPLATE.format(
        alerts_json=embed(alerts_json),
        entity_history_json=embed(entity_history),
        kpis_json=embed(kpis),
        entity_types_json=embed(sorted(risk_df["entity_type"].dropna().unique().tolist())),
        anomaly_types_json=embed(sorted(risk_df["predicted_anomaly_type"].dropna().unique().tolist())),
    )

    OUTPUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_HTML.write_text(html, encoding="utf-8")
    print(f"Static dashboard written to: {OUTPUT_HTML}")
    print(f"Embedded {len(alerts_json)} alerts, history for {len(entity_history)} entities.")
    print("Open it directly in any browser — no server needed.")


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>BehaviorGuard — SOC Alert Queue</title>
<style>
  :root {{
    --bg: #12161c;
    --panel: #1a1f28;
    --panel-2: #212733;
    --border: #2c3441;
    --text: #e6e9ef;
    --text-dim: #8b94a3;
    --text-mute: #5b6472;
    --accent: #4fa8e0;
    --danger: #e0574f;
    --danger-dim: #7a332e;
    --warn: #e0a94f;
    --ok: #4fbf8f;
    --mono: 'Consolas', 'SF Mono', 'Cascadia Code', ui-monospace, monospace;
    --sans: 'Segoe UI', system-ui, -apple-system, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 14px; line-height: 1.5;
  }}
  header {{
    padding: 20px 28px; border-bottom: 1px solid var(--border);
    display: flex; align-items: baseline; justify-content: space-between;
  }}
  header h1 {{ font-size: 18px; font-weight: 600; margin: 0; letter-spacing: 0.2px; }}
  header .sub {{ color: var(--text-dim); font-size: 12px; font-family: var(--mono); }}
  .kpis {{
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 1px;
    background: var(--border); border-bottom: 1px solid var(--border);
  }}
  .kpi {{ background: var(--panel); padding: 16px 20px; }}
  .kpi .label {{ color: var(--text-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
  .kpi .value {{ font-family: var(--mono); font-size: 24px; font-weight: 600; margin-top: 4px; }}
  .kpi .note {{ color: var(--text-mute); font-size: 11px; margin-top: 2px; }}
  .layout {{ display: grid; grid-template-columns: 1fr 420px; gap: 0; min-height: calc(100vh - 140px); }}
  .queue-panel {{ padding: 20px 28px; border-right: 1px solid var(--border); overflow: auto; }}
  .filters {{ display: flex; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; align-items: center; }}
  .filters input, .filters select {{
    background: var(--panel-2); border: 1px solid var(--border); color: var(--text);
    padding: 7px 10px; border-radius: 4px; font-size: 13px; font-family: var(--sans);
  }}
  .filters input[type=text] {{ min-width: 180px; }}
  .filters label {{ color: var(--text-dim); font-size: 12px; display: flex; align-items: center; gap: 6px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{
    text-align: left; padding: 8px 10px; color: var(--text-dim); font-weight: 600;
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px;
    border-bottom: 1px solid var(--border); cursor: pointer; user-select: none;
    position: sticky; top: 0; background: var(--bg);
  }}
  th:hover {{ color: var(--text); }}
  td {{ padding: 8px 10px; border-bottom: 1px solid #1e242e; font-family: var(--mono); font-size: 12.5px; }}
  tr.row {{ cursor: pointer; }}
  tr.row:hover {{ background: var(--panel-2); }}
  tr.row.selected {{ background: #24344a; }}
  .risk-badge {{
    display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600;
  }}
  .risk-high {{ background: var(--danger-dim); color: #ffb3ac; }}
  .risk-med {{ background: #6b5423; color: #f0cf8a; }}
  .risk-low {{ background: #1f3b34; color: #8fd8bd; }}
  .detail-panel {{ padding: 20px; overflow: auto; background: var(--panel); }}
  .detail-panel h2 {{ font-size: 14px; margin: 0 0 4px; }}
  .detail-panel .meta {{ color: var(--text-dim); font-size: 12px; font-family: var(--mono); margin-bottom: 16px; }}
  .section-label {{
    color: var(--text-dim); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px;
    margin: 18px 0 8px; font-weight: 600;
  }}
  .explanation {{
    background: var(--panel-2); border-left: 3px solid var(--accent); padding: 10px 14px;
    font-size: 13px; border-radius: 0 4px 4px 0;
  }}
  .bar-row {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; font-size: 12px; }}
  .bar-label {{ width: 130px; color: var(--text-dim); flex-shrink: 0; }}
  .bar-track {{ flex: 1; height: 8px; background: var(--panel-2); border-radius: 4px; overflow: hidden; }}
  .bar-fill {{ height: 100%; background: var(--accent); }}
  .bar-value {{ width: 42px; text-align: right; font-family: var(--mono); flex-shrink: 0; }}
  .feedback-row {{ display: flex; gap: 8px; margin-top: 10px; }}
  .fb-btn {{
    flex: 1; padding: 8px; border-radius: 4px; border: 1px solid var(--border);
    background: var(--panel-2); color: var(--text); cursor: pointer; font-size: 12px;
  }}
  .fb-btn:hover {{ border-color: var(--accent); }}
  .fb-btn.active-fp {{ background: var(--danger-dim); border-color: var(--danger); color: #ffb3ac; }}
  .fb-btn.active-tp {{ background: #1f3b34; border-color: var(--ok); color: #8fd8bd; }}
  .history-table {{ font-size: 11px; }}
  .history-table td, .history-table th {{ padding: 5px 6px; font-size: 11px; }}
  .empty-hint {{ color: var(--text-mute); text-align: center; padding: 60px 20px; font-size: 13px; }}
  .export-btn {{
    width: 100%; padding: 8px; margin-top: 16px; border-radius: 4px; border: 1px solid var(--accent);
    background: transparent; color: var(--accent); cursor: pointer; font-size: 12px;
  }}
  .export-btn:hover {{ background: var(--accent); color: #0c1720; }}
  ::-webkit-scrollbar {{ width: 10px; height: 10px; }}
  ::-webkit-scrollbar-track {{ background: var(--bg); }}
  ::-webkit-scrollbar-thumb {{ background: var(--border); border-radius: 5px; }}
</style>
</head>
<body>

<header>
  <div>
    <h1>BehaviorGuard — Analyst Alert Queue</h1>
  </div>
  <div class="sub">static export — no server required</div>
</header>

<div class="kpis" id="kpi-row"></div>

<div class="layout">
  <div class="queue-panel">
    <div class="filters">
      <input type="text" id="search" placeholder="Search entity_id...">
      <select id="filter-entity-type"><option value="">All entity types</option></select>
      <select id="filter-anomaly-type"><option value="">All predicted types</option></select>
      <label>Min risk <input type="range" id="filter-risk" min="0" max="1" step="0.01" value="0" style="width:80px"> <span id="filter-risk-val">0.00</span></label>
      <label><input type="checkbox" id="filter-suspicious" checked> Suspicious only</label>
    </div>
    <table id="alert-table">
      <thead>
        <tr>
          <th data-sort="entity_id">Entity</th>
          <th data-sort="entity_type">Type</th>
          <th data-sort="timestamp">Timestamp</th>
          <th data-sort="predicted_anomaly_type">Predicted type</th>
          <th data-sort="calibrated_risk_score">Risk score</th>
        </tr>
      </thead>
      <tbody id="alert-tbody"></tbody>
    </table>
  </div>

  <div class="detail-panel" id="detail-panel">
    <div class="empty-hint">Select an alert from the queue to inspect it.</div>
  </div>
</div>

<script>
const ALERTS = {alerts_json};
const ENTITY_HISTORY = {entity_history_json};
const KPIS = {kpis_json};
const ENTITY_TYPES = {entity_types_json};
const ANOMALY_TYPES = {anomaly_types_json};

let feedback = {{}};
let selectedEventId = null;
let sortKey = 'calibrated_risk_score';
let sortDir = -1;

function renderKPIs() {{
  const el = document.getElementById('kpi-row');
  el.innerHTML = `
    <div class="kpi"><div class="label">Total events scored</div><div class="value">${{KPIS.n_total.toLocaleString()}}</div></div>
    <div class="kpi"><div class="label">Routed past baseline filter</div><div class="value">${{KPIS.n_suspicious.toLocaleString()}}</div><div class="note">${{KPIS.pct_suspicious}}% of traffic</div></div>
    <div class="kpi"><div class="label">Flagged anomalous</div><div class="value">${{KPIS.n_flagged.toLocaleString()}}</div></div>
    <div class="kpi"><div class="label">Top-1% alert budget</div><div class="value">${{KPIS.top1pct_n.toLocaleString()}}</div><div class="note">events</div></div>
  `;
}}

function populateFilters() {{
  const etSel = document.getElementById('filter-entity-type');
  ENTITY_TYPES.forEach(t => {{
    const opt = document.createElement('option'); opt.value = t; opt.textContent = t; etSel.appendChild(opt);
  }});
  const atSel = document.getElementById('filter-anomaly-type');
  ANOMALY_TYPES.forEach(t => {{
    const opt = document.createElement('option'); opt.value = t; opt.textContent = t; atSel.appendChild(opt);
  }});
}}

function riskBadgeClass(score) {{
  if (score >= 0.8) return 'risk-high';
  if (score >= 0.4) return 'risk-med';
  return 'risk-low';
}}

function getFiltered() {{
  const search = document.getElementById('search').value.toLowerCase();
  const etype = document.getElementById('filter-entity-type').value;
  const atype = document.getElementById('filter-anomaly-type').value;
  const minRisk = parseFloat(document.getElementById('filter-risk').value);
  const suspiciousOnly = document.getElementById('filter-suspicious').checked;

  let rows = ALERTS.filter(a => {{
    if (search && !a.entity_id.toLowerCase().includes(search)) return false;
    if (etype && a.entity_type !== etype) return false;
    if (atype && a.predicted_anomaly_type !== atype) return false;
    if (a.calibrated_risk_score < minRisk) return false;
    if (suspiciousOnly && a.cleared) return false;
    return true;
  }});

  rows.sort((a, b) => {{
    let av = a[sortKey], bv = b[sortKey];
    if (typeof av === 'string') return sortDir * av.localeCompare(bv);
    const primary = sortDir * (av - bv);
    if (primary !== 0 || sortKey !== 'calibrated_risk_score') return primary;
    return sortDir * (a.raw_ensemble_score - b.raw_ensemble_score);
  }});

  return rows;
}}

function renderTable() {{
  const rows = getFiltered();
  const tbody = document.getElementById('alert-tbody');
  tbody.innerHTML = rows.map(a => `
    <tr class="row ${{a.event_id === selectedEventId ? 'selected' : ''}}" data-event-id="${{a.event_id}}">
      <td>${{a.entity_id}}</td>
      <td>${{a.entity_type}}</td>
      <td>${{a.timestamp.replace('T', ' ').split('.')[0]}}</td>
      <td>${{a.predicted_anomaly_type}}</td>
      <td><span class="risk-badge ${{riskBadgeClass(a.calibrated_risk_score)}}">${{a.calibrated_risk_score.toFixed(3)}}</span></td>
    </tr>
  `).join('');

  tbody.querySelectorAll('tr.row').forEach(tr => {{
    tr.addEventListener('click', () => {{
      selectedEventId = tr.dataset.eventId;
      renderTable();
      renderDetail();
    }});
  }});
}}

function bar(label, value) {{
  const pct = Math.max(0, Math.min(1, value)) * 100;
  return `
    <div class="bar-row">
      <div class="bar-label">${{label}}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${{pct}}%"></div></div>
      <div class="bar-value">${{value.toFixed(2)}}</div>
    </div>
  `;
}}

function renderDetail() {{
  const panel = document.getElementById('detail-panel');
  if (!selectedEventId) {{
    panel.innerHTML = '<div class="empty-hint">Select an alert from the queue to inspect it.</div>';
    return;
  }}
  const a = ALERTS.find(x => x.event_id === selectedEventId);
  if (!a) return;

  const fb = feedback[a.event_id];
  const history = ENTITY_HISTORY[a.entity_id] || [];

  panel.innerHTML = `
    <h2>${{a.entity_id}} <span style="color:var(--text-dim); font-weight:400;">(${{a.entity_type}})</span></h2>
    <div class="meta">${{a.timestamp}} &middot; predicted: ${{a.predicted_anomaly_type}} &middot; calibrated risk ${{a.calibrated_risk_score.toFixed(3)}} <span style="color:var(--text-mute)">(raw ensemble score ${{a.raw_ensemble_score.toFixed(3)}}, used to rank ties)</span></div>

    <div class="section-label">Contributing factors</div>
    <div class="explanation">${{a.explanation_text}}</div>

    <div class="section-label">Component score breakdown</div>
    ${{bar('Baseline (Tier 1)', a.baseline_anomaly_score)}}
    ${{bar('Sequence detector', a.sequence_anomaly_score)}}
    ${{bar('Graph detector', a.graph_anomaly_score)}}
    ${{bar('Classifier risk', a.classifier_risk)}}

    <div class="section-label">Analyst feedback</div>
    <div class="feedback-row">
      <button class="fb-btn ${{fb === 'false_positive' ? 'active-fp' : ''}}" onclick="markFeedback('${{a.event_id}}','false_positive')">Mark false positive</button>
      <button class="fb-btn ${{fb === 'true_positive' ? 'active-tp' : ''}}" onclick="markFeedback('${{a.event_id}}','true_positive')">Mark true positive</button>
    </div>
    <button class="export-btn" onclick="exportFeedback()">Export feedback log (.csv)</button>

    <div class="section-label">Session history — ${{a.entity_id}}</div>
    <table class="history-table">
      <thead><tr><th>Time</th><th>Resource</th><th>Geo</th><th>Auth</th></tr></thead>
      <tbody>
        ${{history.map(h => `<tr><td>${{h.timestamp.replace('T',' ').split('.')[0]}}</td><td>${{h.resource_accessed}}</td><td>${{h.geo_location}}</td><td>${{h.auth_result}}</td></tr>`).join('')}}
      </tbody>
    </table>
  `;
}}

function markFeedback(eventId, label) {{
  feedback[eventId] = feedback[eventId] === label ? undefined : label;
  renderDetail();
}}

function exportFeedback() {{
  const rows = [['event_id', 'entity_id', 'feedback']];
  Object.entries(feedback).forEach(([eid, label]) => {{
    if (!label) return;
    const a = ALERTS.find(x => x.event_id === eid);
    rows.push([eid, a ? a.entity_id : '', label]);
  }});
  const csv = rows.map(r => r.join(',')).join('\\n');
  const blob = new Blob([csv], {{ type: 'text/csv' }});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url; link.download = 'analyst_feedback.csv';
  link.click();
  URL.revokeObjectURL(url);
}}

document.querySelectorAll('th[data-sort]').forEach(th => {{
  th.addEventListener('click', () => {{
    const key = th.dataset.sort;
    if (sortKey === key) {{ sortDir *= -1; }} else {{ sortKey = key; sortDir = -1; }}
    renderTable();
  }});
}});

['search', 'filter-entity-type', 'filter-anomaly-type', 'filter-suspicious'].forEach(id => {{
  document.getElementById(id).addEventListener('input', renderTable);
}});
document.getElementById('filter-risk').addEventListener('input', (e) => {{
  document.getElementById('filter-risk-val').textContent = parseFloat(e.target.value).toFixed(2);
  renderTable();
}});

renderKPIs();
populateFilters();
renderTable();
</script>

</body>
</html>
"""


if __name__ == "__main__":
    build()