# NetSentinel AI

**Machine Learning-Based Network Intrusion Detection & Real-Time Threat Monitoring System**

NetSentinel AI watches network traffic, groups packets into flows, checks those flows with configurable detection rules and (optionally) a trained machine learning model, scores every suspicious finding from 0 to 100, and shows everything on a dark SOC-style dashboard. It is a defensive tool for networks you own or have permission to monitor.

## Problem statement

Network attacks such as port scans, SYN floods and brute-force attempts leave patterns in traffic metadata. Reading raw packet captures by hand does not scale, and signature-only tools miss behaviour they have no rule for. This project combines transparent rule-based indicators with ML classification of flows, and keeps every alert explainable.

## Objectives

- Capture packet *metadata* (never payloads) and aggregate it into network flows.
- Train and compare four classifiers on intrusion datasets (CICIDS2017, NSL-KDD, or any labelled CSV).
- Detect suspicious behaviour in live traffic using rules, and use ML only when the model is compatible with live features.
- Produce an explainable threat score and a recommended defensive action for every alert.
- Present it through a dashboard that always shows whether data is **live capture** or **demo simulation**.

## Features

| Area | What it does |
|---|---|
| Dashboard | Status, interface, packets, flows, threats, throughput, protocol/attack distribution, timeline, top IPs and ports, recent alerts |
| Live Monitoring | Start / stop / pause / resume / clear, interface and mode selection, live packet feed, top active flows |
| Traffic Explorer | Server-side search, pagination, protocol / IP / threat / severity / time filters, flow details, CSV export |
| Alerts Center | Filters, sorting, details with score breakdown, acknowledge, resolve, CSV export (stored in SQLite) |
| IP Intelligence | Per-IP connections, packets, bytes, protocols, ports, first/last seen, related alerts, threat score. Local data only |
| ML Models | Upload or create datasets, preview, pick label and features, train, compare, view metrics, activate for live use, analyze datasets |
| History | Past sessions, their alerts, analysis history, export, clear with confirmation |
| Settings | Validated thresholds, timeouts, severity bands, rule toggles, sound and refresh options, stored in SQLite |

## Technologies

Python 3.11+, Flask, Flask-SocketIO, Scapy, scikit-learn, pandas, NumPy, joblib, SQLite, HTML/CSS/JavaScript, Chart.js, Socket.IO, pytest.

## Project architecture

```
app.py              Flask app factory, error handling, logging, Socket.IO
config.py           Paths, default settings, validation rules
core/               capture_engine, packet_analyzer, flow_manager, feature_extractor,
                    rule_engine, threat_scoring, detection_engine, traffic_simulator
ml/                 dataset_loader, preprocessing, train, evaluate, predict, model_manager
services/           database_service, alert_service, traffic_service, monitoring_service
routes/             dashboard, analysis, monitoring, alerts, models, settings blueprints
database/schema.sql SQLite schema
templates/ static/  Pages, CSS, JavaScript
tests/              pytest suite (synthetic data only)
```

Pipeline: `Network interface -> Scapy capture -> packet parsing -> flow aggregation -> feature extraction -> detection engine (rules + optional ML) -> threat scoring -> alert (SQLite) -> dashboard (Socket.IO)`.

## ML workflow

1. Load CSV (NSL-KDD files without a header are recognised; column names are normalised, e.g. `Flow Duration` becomes `flow_duration`).
2. Clean: drop rows with no label, drop duplicates, convert infinity to missing, impute missing values.
3. Encode categorical features (one-hot) and the label (label encoder); optional `SelectKBest` feature selection.
4. Stratified train/test split. Everything fits inside one scikit-learn `Pipeline`, so preprocessing is learned from training data only (no leakage) and is identical at prediction time.
5. Train Random Forest, Decision Tree, Logistic Regression and Gradient Boosting (class-weighted where supported).
6. Evaluate **only on the held-out test split**: accuracy, balanced accuracy, macro precision / recall / F1, confusion matrix, per-class report, attack detection rate, false alarm rate.
7. Save the pipeline and metadata with joblib; metadata is also stored in SQLite.

Why accuracy is not enough: intrusion datasets are heavily imbalanced (mostly benign). A model that always says "benign" scores high accuracy while catching nothing. The UI explains this when imbalance is detected and highlights macro F1, balanced accuracy and attack detection rate.

## Network monitoring workflow

Scapy captures packets in a background thread. `packet_analyzer` keeps only metadata (timestamp, IPs, ports, protocol, size, TCP flags, DNS-query marker). Payloads are never stored. `flow_manager` groups packets by 5-tuple (direction-independent), expires idle flows, caps the number of active flows and evicts the oldest when full, so memory stays bounded. `feature_extractor` produces 18 flow features: duration, packet and byte totals, forward / reverse packets, packet size min / max / mean / std, packet and byte rates, SYN / ACK / FIN / RST counts, ports and protocol.

## Detection logic

Rule-based (always available, adjustable in Settings):

| Rule | Indicator |
|---|---|
| Port scan | One source touches many distinct destination ports inside the time window |
| SYN flood | Many SYN packets to a host compared with ACKs |
| Traffic flood | Packet rate or byte rate above threshold |
| Repeated connections | Same source repeatedly connecting to the same host and port |
| DNS anomaly | Unusually many DNS queries from one source |
| Volume anomaly | Traffic suddenly several times above the running baseline |
| Suspicious ports | Connections to configurable ports (default 23, 445, 3389, 4444, 5900, 6667) |

Alert text says "indicators of suspicious behaviour", never "an attack is happening".

ML detection is applied to live flows **only** when the active model uses exclusively live-compatible flow features (train with *Use live flow features only*). A model trained on raw CICIDS2017 or NSL-KDD columns is never fed live features; the app refuses to activate it and explains why. Models trained on synthetic data are only used on demo traffic. Every alert is labelled *Rule-Based Detection* or *ML Detection*, and demo alerts carry a *DEMO SIMULATION* badge.

## Threat scoring

Score 0-100, fully explainable (each alert stores a list of reasons with points):

- Highest rule weight (port scan 45, SYN flood 55, traffic flood 45, repeated connections 35, DNS anomaly 30, volume anomaly 30, suspicious port 20)
- Plus up to 25 for how far the value exceeds its threshold
- Plus up to 20 when several rules fire together
- Plus ML points (30 + 30 x confidence; halved when a rule also fired)
- Plus up to 15 for repeated alerts from the same source in the last 10 minutes

Severity: 0-24 LOW, 25-49 MEDIUM, 50-74 HIGH, 75-100 CRITICAL (bands editable in Settings). No random numbers are used outside demo traffic generation.

## Installation (Windows, PowerShell)

1. Install Python 3.11 or newer:
   ```powershell
   winget install Python.Python.3.11
   ```
   Close and reopen PowerShell, then check `python --version`.
2. Open the project in VS Code:
   ```powershell
   cd C:\path\to\NetSentinel-AI
   code .
   ```
3. Create and activate a virtual environment:
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   If activation is blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
4. Install dependencies:
   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
5. Install **Npcap** (needed for real capture) from https://npcap.com. During setup keep *Install Npcap in WinPcap API-compatible Mode* ticked. Reboot if the installer asks.
6. Check that Scapy sees your interfaces:
   ```powershell
   python -c "from scapy.all import get_if_list; print(get_if_list())"
   ```

Linux / macOS: `python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt`, and run with `sudo` for live capture.

## Dataset preparation

- **CICIDS2017**: download the *MachineLearningCSV* files from https://www.unb.ca/cic/datasets/ids-2017.html and copy one or more CSVs into `datasets/`.
- **NSL-KDD**: download `KDDTrain+.txt` (from the NSL-KDD page at https://www.unb.ca/cic/datasets/nsl.html), rename it to `KDDTrain+.csv` and copy it to `datasets/`. The headerless 41-feature format is detected automatically.
- **Your own CSV**: use *Upload CSV* on the ML Models page (CSV only, 512 MB limit).
- **No dataset?** Click *Create synthetic demo dataset*. It is generated, clearly named `SYNTHETIC_demo_flows.csv`, and everything trained from it is badged SYNTHETIC.

For large files (CICIDS2017 has about 2.8 million rows) keep the row limit at 200,000 or lower; sampling preserves class proportions. Gradient Boosting is slow, so its training set is capped at 60,000 rows.

## Training a model

```powershell
python app.py
```
Open http://127.0.0.1:5000/models, select a dataset, check the label column, choose algorithms, and click **Start training**. Progress and results appear on the page; saved models appear in the *Model Performance* tab. Tick *Use live flow features only* if you want a model that can score live traffic.

## Running

```powershell
python app.py
```
Open http://127.0.0.1:5000. Port and host can be changed with the `NETSENTINEL_PORT` and `NETSENTINEL_HOST` environment variables.

## Monitoring modes

- **Demo simulation**: go to *Live Monitoring*, choose *Demo simulation*, click *Start*. The simulator produces normal traffic plus occasional port scans, SYN floods, DNS bursts and brute-force-like repeats from documentation-range IPs. A purple banner and badges mark everything as simulated.
- **Live packet capture**: open **PowerShell or VS Code as Administrator**, activate the virtualenv, run `python app.py`, choose *Live capture*, pick the interface, click *Start*. Only metadata is kept. If Npcap or Scapy is missing the app says so and the other modes keep working.
- **Dataset analysis**: *ML Models -> Dataset Analysis* runs a saved model over a CSV and, when labels exist, compares predictions with them.

## Output

[Dashboard · NetSentinel AI.pdf](https://github.com/user-attachments/files/35747608/Dashboard.NetSentinel.AI.pdf)
[Live Monitoring · NetSentinel AI.pdf](https://github.com/user-attachments/files/35747607/Live.Monitoring.NetSentinel.AI.pdf)
[Alerts Center · NetSentinel AI.pdf](https://github.com/user-attachments/files/35747606/Alerts.Center.NetSentinel.AI.pdf)
[IP Intelligence · NetSentinel AI.pdf](https://github.com/user-attachments/files/35747605/IP.Intelligence.NetSentinel.AI.pdf)


## Testing

```powershell
python -m pytest tests -q
```
Covers cleaning, training, held-out evaluation, persistence, prediction guards, packet and flow features, every detection rule, scoring, database and settings, alert workflow, upload safety, routes, and monitoring controls. Tests use clearly synthetic data only.

## Limitations

- Live ML needs a model trained on the 18 flow features this app can compute; public datasets have many features that live capture does not produce, so by design they fall back to rules.
- Rule thresholds are generic and should be tuned per network.
- Flow features come from observed packets inside this program's timeouts, which differ from the CICFlowMeter tool that produced CICIDS2017, so scores on live data cannot be assumed to match published dataset results.
- Encrypted traffic is analysed by metadata only.
- Single-user local tool: no login, intended to bind to `127.0.0.1`.
- The Python capture loop is fine for home and lab networks, not for multi-gigabit links.

## Future improvements

Flow inter-arrival-time features, model retraining from the UI on captured labelled sessions, PCAP import, email/webhook notifications, user accounts, and Docker packaging.

## Internship learning outcomes

Packet and flow analysis, TCP flag behaviour, building a leakage-free scikit-learn pipeline, evaluating imbalanced data honestly, threshold-based detection design, Flask API design with SQLite, real-time updates with Socket.IO, input validation and safe file handling, and writing automated tests.

## How it works, for a technical interview

1. Scapy sniffs packets; we turn each into a small metadata record.
2. Records go through a bounded queue to a worker that updates a flow table keyed by the 5-tuple.
3. Each record also feeds a sliding-window rule engine (per-source port sets, SYN/ACK counts, DNS counts).
4. When flows end, 18 features are computed. If a compatible, non-synthetic model is active, it predicts a class and confidence.
5. Rule indicators and ML output are combined into one score with reasons, stored as an alert, and pushed to the dashboard.
6. The ML side is trained offline (or from the UI) with a stratified split and a single pipeline, and judged by macro F1 and attack detection rate.

### Likely questions

- **Why flows and not packets?** Attacks are behaviours over many packets; a single packet rarely shows a scan or flood.
- **Why rules for live traffic?** Dataset features and live features differ. Feeding mismatched features to a model gives confident nonsense, so the app only uses models trained on features it can really compute.
- **How do you avoid data leakage?** Split first, fit imputer / scaler / encoder inside the pipeline on training data only, evaluate on the untouched test split.
- **Why not just report accuracy?** Class imbalance. Use macro F1, balanced accuracy, per-class recall, false alarm rate.
- **How is memory bounded?** Flow table cap with oldest-eviction, flow and active timeouts, bounded packet queue, pruned sliding windows, stored-packet limit.
- **How do you prevent SQL injection / path traversal?** Parameterised queries; `secure_filename`, basename-only dataset names and a real-path check against the dataset folder.
- **What would you improve?** See Future improvements.

## System Architecture & Block Diagram

![NetSentinel AI Architecture](docs/architecture.png)

## Resume description

**NetSentinel AI** - Built a Flask-based network intrusion detection system that captures packet metadata with Scapy, aggregates flows, and detects scans, SYN floods and DNS anomalies with configurable rules plus scikit-learn models (Random Forest, Decision Tree, Logistic Regression, Gradient Boosting) trained on CICIDS2017 / NSL-KDD. Implemented explainable 0-100 threat scoring, a real-time SOC dashboard (Socket.IO, Chart.js), SQLite persistence, and a pytest suite.

## Documentation

- `docs/Internship_Project_Report.md` and `docs/Internship_Project_Report.docx`: full internship report
- `docs/WINDOWS_SETUP.md`: step-by-step Windows 10/11 and VS Code setup
- `docs/VIVA_AND_RESUME.md`: viva questions and answers, resume description
- `docs/VERIFICATION_STATUS.md`: what was and was not verified

## Ethical use

Monitor only networks and systems you own or are authorised to monitor. The tool performs no scanning, exploitation, payload capture or automated blocking.

## System Architecture & Block Diagram

![NetSentinel AI Architecture](docs/architecture.png)

## System Architecture & Block Diagram

![NetSentinel AI Architecture](docs/architecture.webp)
