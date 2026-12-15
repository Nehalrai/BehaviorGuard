# BehaviorGuard - Explainable, Cascade-Based Behavioral Anomaly Detection

A security analytics project built with **Python + PyTorch + XGBoost**, demonstrating peer-group behavioral baselining, sequence-aware and graph-based intrusion detection, and calibrated, explainable risk scoring - with detection quality *measured* against labelled attacks, not just claimed.

Built for the **Honeywell Campus Connect hackathon** (problem statement: *AI-Powered Behavioral Anomaly Detection for Cybersecurity*). Independent portfolio project, not an official Honeywell product.

![Dashboard demo](dashboard.gif)

---

## What It Does

Rule-based security tools miss the attacks that matter most: stolen credentials, insider misuse and lateral movement all look like *legitimate* logins to a static rule, and SOC teams drown in alerts they can't prioritise. BehaviorGuard learns what normal looks like for every entity in a network - users, service accounts and edge devices - and flags deviations in near real-time, whether the target is a cloud server, an industrial edge gateway or a POS terminal.

- **Baselining (who's normal)**: every entity gets a peer-group + individual behavioral baseline (login hours, geo, resource access, session duration), updated via an exponentially weighted moving average so legitimate behavior drift is not flagged forever.
- **Detection (what's not)**: a cheap statistical filter clears ~90% of traffic instantly; only the suspicious tail is escalated to an LSTM autoencoder (sequence anomalies) and a GraphSAGE GNN (relational anomalies like lateral movement).
- **Explanation (why it matters)**: every alert carries a SHAP-derived, analyst-readable explanation - not just a risk number - surfaced through a ranked, filterable dashboard with a false-positive/true-positive feedback loop.
- **Attack coverage**: brute force, credential stuffing, impossible travel, lateral movement, device spoofing, low-and-slow exfiltration, and gradual insider drift, injected into 30 days of synthetic traffic.

---

## Architecture

```
Access Event
     │
     ▼
Peer-Group Baseline Filter (Isolation Forest + EWMA)
     │   clears ~90% of traffic; cold-start via peer-group scoring
     ▼
 ┌────────────────────┬─────────────────────┐
 │  Sequence Detector  │   Graph Detector    │
 │  (LSTM Autoencoder) │   (GraphSAGE GNN)   │
 └──────────┬──────────┴──────────┬──────────┘
            └──────────┬──────────┘
                       ▼
            Anomaly Classifier (XGBoost)
                       │
                       ▼
            SHAP Explainability Layer
                       │
                       ▼
     Risk Engine (ensemble + isotonic calibration)
                       │
                       ▼
     Analyst Dashboard ──feedback loop──► Baseline Filter
```

**Cascade design**: only ~10% of traffic ever reaches the expensive sequence/graph models, which is what makes near-real-time scoring feasible at scale (see [Results](#results)).

---

## Tech Stack

Python 3.11+ · NumPy/Pandas/Faker (synthetic data) · scikit-learn (Isolation Forest, isotonic calibration) · PyTorch (LSTM autoencoder) · PyTorch Geometric (GraphSAGE) · XGBoost · SHAP · Streamlit + vanilla HTML/JS (dashboard) · Matplotlib

---

## Engineering Decisions Worth Noting

**Cascade over monolithic scoring** - Running one heavy model on every event doesn't scale. A cheap Isolation Forest + EWMA filter screens 100% of traffic and clears ~90% of it; only the suspicious tail is expensive to score.

**Why XGBoost, not a deep model, for classification** - For structured/tabular features at this scale, gradient-boosted trees outperform deep nets, train in seconds, handle class imbalance via class-balanced sample weights, and pair directly with SHAP.

**GraphSAGE for lateral movement specifically** - Lateral movement is a relational problem - "is this entity-resource edge unusual given the graph's structure?" - which a flat per-entity feature vector can't represent. The GNN is trained as a link-prediction task on the entity-resource access graph.

**Calibrated risk score, not a raw weighted sum** - Component scores (baseline, sequence, graph, classifier) are combined and then remapped via isotonic regression against ground truth, so the final score behaves like a probability instead of an arbitrary number.

**Tie-breaking under score saturation** - Isotonic regression assigns whole score ranges a flat 1.0, which creates ties. The pre-calibration ensemble score is used as a secondary sort key so the alert queue still ranks tied alerts meaningfully.

**Cold-start via peer-group baselines** - New entities have no history, so they are scored against a peer-group baseline (by `entity_type`) that blends toward an individual baseline as history accumulates.

**Realistic synthetic sequences** - Normal sessions are generated from a Markov chain of commands, so the sequence model has real structure to learn. Uniformly random commands gave it nothing to model.

---

## Results

Evaluated on a synthetic dataset of 21,966 access events (596 true anomalies, 2.71% anomaly rate):

| Metric | Value |
|---|---|
| ROC-AUC / PR-AUC | 0.967 / 0.920 |
| Precision @ top-1% alert budget | 100% |
| Recall @ top-1% / top-2% alert budget | 36.7% / 73.7% |
| End-to-end classification accuracy | 99.6% |
| Traffic cleared by cheap Tier-1 filter | 90.0% (91.4% recall of true anomalies) |
| Cold-start vs established entity recall (Tier 1) | 60.9% vs 94.0% |
| Full pipeline runtime (CPU only) | ~27s |

Numbers shift slightly between runs because training is not fully seeded. Alert-budget precision is measured in-sample (the calibrator is fit on the same labelled data), and accuracy is dominated by the normal class, so per-class results in `docs/report.pdf` are the more informative view.

---

| Architecture | Analyst Dashboard |
|---|---|
| ![Architecture](architecture_diagram.png) | ![Dashboard](dashboard.gif) |

More charts (detection funnel, classifier confusion matrix) are in [`/outputs`](outputs).

---

## Known Simplifications → Production Upgrade Path

| Current (Portfolio) | Production |
|---|---|
| Synthetic access-log data | Real SIEM/EDR log ingestion |
| Fixed 90th-percentile Tier-1 threshold | Dynamically tuned against a live alert budget |
| Peer groups proxied by `entity_type` only | Role/department-aware peer clustering |
| Closed-world graph (fixed entity/resource set at train time) | Inductive GNN or periodically refreshed embeddings |
| Analyst feedback is logged to a file only | Feedback retrains or retunes baselines automatically |
| Local model artifacts (`.pt` / `.pkl`) | Model registry + versioned deployment |
| Streamlit / static HTML dashboard | Full SOC platform integration (SIEM, ticketing) |

---

## Running Locally

```bash
git clone https://github.com/Nehalrai/BehaviorGuard.git
cd BehaviorGuard
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# First run - generates synthetic data, then runs the full pipeline
python src/pipeline/run_pipeline.py --regenerate-data

# Subsequent runs (data already exists)
python src/pipeline/run_pipeline.py

# Dashboard
python -m streamlit run dashboard/dashboard.py
# or, for a no-server static version:
python dashboard/build_static_dashboard.py   # then open dashboard/dashboard_static.html
```

`dashboard_static.html` is generated, not committed - it only exists after running the pipeline and the build script.

---

## Project Structure

```
BehaviorGuard/
├── data/raw/                 # synthetic data (generated by data_generator.py)
├── src/
│   ├── data_generator.py     # synthetic access logs + 7 attack patterns
│   ├── baseline/             # Tier 1: peer-group + EWMA baseline, Isolation Forest
│   ├── detection/            # Tier 2: LSTM sequence detector + GraphSAGE GNN
│   ├── classification/       # Tier 3: XGBoost attack-type classifier
│   ├── explainability/       # SHAP explanation layer
│   ├── risk_engine/          # ensemble + isotonic calibration
│   └── pipeline/             # orchestration + evaluation
├── dashboard/                # Streamlit + static HTML analyst dashboards
├── docs/                     # report
├── outputs/                  # generated charts + metrics
├── dashboard.gif             # README demo
├── architecture_diagram.png  # README architecture
├── PROJECT_SPEC.md           # full technical specification
└── requirements.txt
```

---

## Using the Dashboard

The dashboard ranks every alert by calibrated risk score. Click an alert to see its attack type, the per-model score breakdown, and the SHAP-based reasons it was flagged; mark it true/false positive to log analyst feedback. Filter by entity type or attack class to triage by context.

Full technical specification (constraints, schema, architecture rationale) is in [`PROJECT_SPEC.md`](PROJECT_SPEC.md). Assumptions, metrics and limitations are in [`docs/report.pdf`](docs/report.pdf).

## License

MIT - see [LICENSE](LICENSE).
