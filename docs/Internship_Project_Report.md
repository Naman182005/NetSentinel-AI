---
title: "NetSentinel AI: Machine Learning-Based Network Intrusion Detection and Real-Time Threat Monitoring System"
subtitle: "Internship Project Report"
---

# 1. Project Title and Abstract

**Title:** NetSentinel AI: Machine Learning-Based Network Intrusion Detection and Real-Time Threat Monitoring System

**Abstract.** NetSentinel AI is a defensive network monitoring application written in Python. It captures packet metadata with Scapy, groups packets into network flows, and analyses them with two complementary detectors: configurable rule-based indicators (port scans, SYN floods, traffic floods, repeated connection attempts, DNS anomalies, volume anomalies and suspicious ports) and machine learning classifiers (Random Forest, Decision Tree, Logistic Regression and Gradient Boosting) trained with scikit-learn on intrusion datasets such as CICIDS2017 and NSL-KDD or on any uploaded labelled CSV. Each finding receives an explainable threat score from 0 to 100 and a severity level, is saved to SQLite, and is shown on a web dashboard built with Flask, Chart.js and Socket.IO. The system has three operating modes (dataset analysis, real packet monitoring and clearly labelled demo simulation) and refuses to apply a machine learning model to live traffic unless the model was trained on features the live pipeline can actually compute. This report describes the design, implementation and testing of the project and states plainly which parts could and could not be verified in the development environment.

# 2. Introduction

Computer networks carry sensitive data and are constantly probed and attacked. Security operations centres rely on monitoring tools that turn raw network activity into alerts an analyst can act on. Two broad techniques are used: signature or rule-based detection, which is transparent but only finds behaviour someone wrote a rule for, and anomaly or machine learning based detection, which can generalise to patterns seen in training data but is harder to explain and depends heavily on the quality and match of its data.

The aim of this internship project was to build a complete small-scale system that demonstrates both techniques end to end: from a network interface, through packet parsing, flow aggregation and feature extraction, to detection, scoring, alerting and a dashboard. The project is intended for networks owned by, or authorised for monitoring by, the user.

# 3. Problem Statement

Manual inspection of packet captures does not scale, and traffic metadata contains recognisable patterns of hostile activity, for example one host touching hundreds of ports, or thousands of connection requests that are never completed. Existing open-source tools are powerful but complex to set up and difficult to learn from. Public intrusion datasets are widely used for research, yet models trained on them often cannot be used on live traffic because the dataset features (for example inter-arrival-time statistics produced by a particular flow tool) are not what a simple live capture produces. There is a need for a compact, understandable system that (a) detects suspicious behaviour in traffic metadata, (b) uses machine learning honestly, only where its input features match, and (c) explains every alert.

# 4. Objectives

1. Capture packet metadata (not payloads) from a network interface with Scapy.
2. Aggregate packets into flows and compute a defined set of flow features while keeping memory bounded.
3. Implement configurable rule-based detection for common attack indicators.
4. Implement a machine learning pipeline to load, clean, split, train, compare, evaluate, save, load and use classifiers.
5. Provide an explainable 0 to 100 threat score and severity level for each alert.
6. Present live and historical information in a SOC-style web dashboard with real controls.
7. Store alerts, traffic summaries, sessions, model metadata and settings in SQLite so they persist after restart.
8. Keep demonstration data clearly separate from real traffic and real dataset results.
9. Provide automated tests and documentation suitable for Windows 10/11 and Visual Studio Code.

# 5. Existing System and Proposed System

**Existing systems.** Established tools include Wireshark (packet inspection by hand), Snort and Suricata (signature-based intrusion detection engines), Zeek (network analysis framework) and commercial SIEM products. They are mature and fast but have a steep learning curve, large rule sets and dedicated configuration. Research code that applies machine learning to datasets such as CICIDS2017 usually stops at a notebook and does not connect to live traffic or to an alerting interface.

**Limitations of the existing approaches (relative to this project's goals).** Signature engines do not learn from labelled data; notebook-based ML work lacks a deployment path; many tutorials silently feed mismatched features to a model, producing confident but meaningless predictions; and many demonstrations mix simulated and real data without saying so.

**Proposed system.** NetSentinel AI is a single Python application that combines a flow-based rule engine, an optional ML classifier gated by a feature-compatibility check, an explainable score, persistent storage and a web dashboard. It is deliberately small enough to read and explain in full. It is not intended to replace production intrusion detection systems.

# 6. Hardware and Software Requirements

The values below are recommendations for running the project. They are not benchmarked minimums.

**Hardware (recommended)**

| Item | Recommendation |
|---|---|
| Processor | Dual-core 64-bit CPU or better |
| Memory | 8 GB RAM (more for large datasets such as the full CICIDS2017 files) |
| Storage | 2 GB free, plus space for datasets |
| Network | A network adapter that Npcap supports on Windows |

**Software**

| Item | Details |
|---|---|
| Operating system | Windows 10 or 11 (primary target); Linux and macOS also possible |
| Python | 3.11 or newer (development and testing used Python 3.13) |
| Packages | Flask, Flask-SocketIO, simple-websocket, Scapy, scikit-learn, pandas, NumPy, joblib, pytest (see `requirements.txt`) |
| Packet capture driver | Npcap (Windows), with administrator rights for live capture |
| Browser | Any current browser with internet access for the Chart.js and Socket.IO client CDN files |
| Editor | Visual Studio Code |

# 7. System Architecture

The application is a monolithic Flask service with a background processing thread. The data path is:

`Network interface -> Packet capture -> Packet parsing -> Flow aggregation -> Feature extraction -> Detection engine -> Threat scoring -> Alert generation -> Dashboard`

| Layer | Modules | Responsibility |
|---|---|---|
| Capture | `core/capture_engine.py`, `core/packet_analyzer.py` | Scapy sniffing, interface discovery, conversion of each packet into a metadata record |
| Flow handling | `core/flow_manager.py`, `core/feature_extractor.py` | Flow table keyed by direction-independent 5-tuple, timeouts, eviction, 18 live features |
| Detection | `core/rule_engine.py`, `core/detection_engine.py`, `core/threat_scoring.py` | Sliding-window rules, ML prediction when compatible, scoring and explanations |
| Simulation | `core/traffic_simulator.py` | Clearly labelled demo traffic |
| Machine learning | `ml/*.py` | Dataset loading, preprocessing, training, evaluation, prediction, model storage |
| Services | `services/*.py` | SQLite access, alerts, traffic history, monitoring session control |
| Web | `routes/*.py`, `templates/`, `static/` | REST API, pages, charts, Socket.IO events |

The monitoring service owns the current state (stopped, running or paused), the selected mode, a bounded packet queue and the worker thread. Packets are pushed to the queue by the capture thread or the simulator. The worker updates flows, feeds the rule engine, expires old flows, classifies finished flows if a compatible model is active, scores findings and stores alerts. If Flask-SocketIO is installed, statistics and alerts are pushed to the browser; otherwise the dashboard falls back to periodic polling of `/api/monitoring/status`.

# 8. Project Workflow

1. The user chooses a mode and, for live capture, an interface, and presses Start.
2. Packets (or simulated records) become metadata records: timestamp, source and destination address, ports, protocol, size, TCP flags and a DNS-query marker. Payloads are never stored.
3. Each record updates its flow and the rule engine's sliding windows.
4. Rule indicators are evaluated periodically. Finished flows have their features extracted and, if an eligible model is active, classified.
5. Indicators and model output are combined into a score with a list of reasons. If the score reaches the alert threshold, an alert is created, with a cooldown to avoid floods of duplicates.
6. Alerts, packet summaries and flows are written to SQLite. Statistics are published to the dashboard.
7. On Stop, the session record is completed. Sessions, alerts and traffic remain available in the History, Alerts and Traffic pages after restarting the application.

Separately, the user can upload or select a dataset on the ML Models page, train and compare models, inspect their metrics, analyse a dataset with a saved model, and optionally activate a compatible model for monitoring.

# 9. Dataset Description

The system supports the following data sources.

**CICIDS2017.** Published by the Canadian Institute for Cybersecurity, it contains labelled flow records derived from five days of lab network traffic in July 2017, including benign traffic and attacks such as brute force, denial of service, web attacks, botnet, port scan and distributed denial of service. The flow records contain about eighty features produced by the CICFlowMeter tool.

**NSL-KDD.** A cleaned version of the KDD Cup 1999 dataset, with 41 connection features and a label, grouped into denial of service, probe, remote-to-local and user-to-root attack categories. The loader recognises the headerless file format.

**Uploaded CSV.** Any labelled CSV can be uploaded. Column names are normalised (lower case, non-alphanumeric characters replaced by underscores) so inconsistent headers, for example `Flow Duration`, are handled.

**Synthetic demo dataset.** If no dataset is available, the application can generate `SYNTHETIC_demo_flows.csv` (6,000 rows by default) with four classes: BENIGN, PortScan, DoS and BruteForce. It uses the 18 live flow features and exists only to demonstrate the pipeline. Its classes are deliberately easy to separate, so scores obtained on it must not be read as real-world performance. The name prefix `SYNTHETIC_` is used throughout the application to badge such data and any model trained from it.

**Statement on datasets used in this project.** The CICIDS2017 and NSL-KDD files were not available in the development environment, so **no results on those datasets are reported here.** The support for them is implemented but its behaviour on the real files has not been verified by me.

# 10. Data Preprocessing

Preprocessing is implemented in `ml/dataset_loader.py` and `ml/preprocessing.py`.

| Step | Implementation |
|---|---|
| Loading | `pandas.read_csv`; headerless NSL-KDD detected; row-limited reading with random sampling for large files |
| Column normalisation | Lower-case names with underscores |
| Label cleaning | Whitespace stripped; rows with empty labels removed |
| Duplicate removal | `drop_duplicates` |
| Infinite values | Replaced by missing values (counted in the cleaning report) |
| Missing values | Median imputation for numeric columns; most-frequent imputation for categorical columns |
| Categorical features | One-hot encoding (limited to 30 categories per feature) |
| Scaling | `StandardScaler` for numeric features |
| Constant features | Removed with `VarianceThreshold` |
| Feature selection | Optional `SelectKBest` (ANOVA F-test) |
| Label encoding | `LabelEncoder`; optional binary mode (BENIGN versus ATTACK) |
| Rare classes | Classes with fewer than two samples are dropped and reported |
| Split | Stratified train/test split when every class is large enough, otherwise a plain split (reported in the results) |
| Large data | Stratified row cap preserving class proportions; Gradient Boosting training set capped at 60,000 rows |

All fitted steps (imputer, scaler, encoder, selector, classifier) live in one scikit-learn `Pipeline`. The pipeline is fitted on the training split only, which prevents test data from influencing preprocessing, and the same fitted pipeline is used at prediction time.

# 11. Machine Learning Algorithms

| Algorithm | Settings | Notes |
|---|---|---|
| Random Forest | 100 trees, balanced subsample class weights | Ensemble of decision trees; robust, provides feature importances |
| Decision Tree | Maximum depth 25, balanced class weights | Simple and easy to explain; can overfit |
| Logistic Regression | Up to 300 iterations, balanced class weights | Linear baseline; needs scaled features |
| Gradient Boosting | scikit-learn defaults, training rows capped | Sequential boosted trees; slowest to train |

Class weights are used so that rare attack classes are not ignored. Confidence is the maximum predicted class probability.

# 12. Model Training and Evaluation

Training runs in a background thread so the web page stays responsive; the page polls a job status endpoint for progress. Only one job runs at a time. After training, every model is evaluated **only on the held-out test split**:

- accuracy, balanced accuracy
- macro precision, recall and F1 (and weighted versions)
- confusion matrix and per-class classification report
- attack detection rate (share of attack rows predicted as any attack) and false alarm rate (share of benign rows predicted as attack)
- training duration, training and test sample counts, number of features, and top feature importances for tree models

Because intrusion data is usually dominated by benign traffic, the application detects class imbalance (largest class at least five times the smallest) and shows a note explaining that accuracy alone is misleading, directing attention to macro F1, balanced accuracy, per-class recall and the attack detection rate.

**Results actually obtained in this project.** The only training run performed during development used the synthetic demo dataset (6,000 rows, 20% held out, live flow features, stratified split). Results on the 1,200-row test split are shown below.

| Algorithm | Accuracy | Macro F1 | Attack detection | False alarm rate | Training time |
|---|---|---|---|---|---|
| Random Forest | 100.00% | 100.00% | 100.00% | 0.00% | 0.44 s |
| Decision Tree | 99.75% | 99.64% | 99.72% | 0.24% | 0.04 s |
| Logistic Regression | 99.75% | 99.65% | 100.00% | 0.36% | 0.04 s |
| Gradient Boosting | 100.00% | 100.00% | 100.00% | 0.00% | 5.88 s |

**These figures are for synthetic data only.** The classes were generated to be separable, so near-perfect scores are expected and are not evidence that the models would detect real attacks. Times depend on the machine used. No evaluation on CICIDS2017, NSL-KDD or any real capture has been performed.

# 13. Intrusion Detection Methodology

NetSentinel AI uses three detection sources, always labelled in the interface: **Rule-Based Detection**, **ML Detection** and **Demo Simulation**.

**Model compatibility.** A model is eligible for live traffic only if every one of its input features is one of the 18 live flow features and it has no categorical features. The model manager checks this and the activation request is refused otherwise, with the reason. A model trained on synthetic data is only applied to demo simulation traffic, never to real captured traffic. Prediction errors, such as missing columns, raise a clear error rather than returning guesses.

**Threat scoring.** The score is built from transparent parts and every alert stores the reasons:

- the highest weight among triggered rules (port scan 45, SYN flood 55, traffic flood 45, repeated connections 35, DNS anomaly 30, volume anomaly 30, suspicious port 20);
- up to 25 further points for how far the observed value exceeds its threshold;
- up to 20 points when several rules fire together;
- ML points of 30 plus 30 times the model confidence (halved when a rule also fired);
- up to 15 points for repeated alerts from the same source in the previous ten minutes;
- the total is limited to 100.

Default severity: 0 to 24 LOW, 25 to 49 MEDIUM, 50 to 74 HIGH, 75 to 100 CRITICAL; the bands can be changed in Settings. Alert wording describes "indicators of suspicious behaviour" and never asserts that an attack is confirmed. A recommended defensive action is attached to each category.

# 14. Rule-Based Detection

Thresholds below are the defaults and are adjustable on the Settings page, which validates every value.

| Rule | What it looks at | Default |
|---|---|---|
| Port scan | Distinct destination ports contacted by one source (SYN or UDP requests) in the time window | 20 ports in 10 s |
| SYN flood | SYN packets to one host, and the ratio of SYN to ACK | 150 SYNs and ratio of 3 |
| Traffic flood | Packet rate or byte rate from one source | 800 packets/s or 5,000,000 bytes/s |
| Repeated connections | New connections from one source to the same host and port | 30 in the window |
| DNS anomaly | DNS queries from one source | 60 in the window |
| Volume anomaly | Current packets per second against a running baseline | 3 times the baseline |
| Suspicious ports | Connections to a configurable port list | 23, 445, 3389, 4444, 5900, 6667 |

Each rule can be switched off, and a cooldown (30 s by default) stops the same finding from repeating continuously. Sliding windows are pruned, and the flow table, packet queue and stored-packet count are limited, so memory use stays bounded in long sessions.

# 15. Flask Backend Implementation

`app.py` contains an application factory that sets up rotating-file logging, the upload size limit, the database, the blueprints and a global error handler. The handler returns JSON for `/api/` paths and an error page otherwise, and never shows stack traces to the user; details go to `logs/netsentinel.log`.

| Blueprint | Main endpoints |
|---|---|
| dashboard | `/`, `/about`, `/api/dashboard` |
| monitoring | `/monitoring`, `/api/monitoring/status`, `/interfaces`, `/rules`, `/start`, `/pause`, `/resume`, `/stop`, `/clear`, `/flows` |
| alerts | `/alerts`, `/api/alerts`, `/api/alerts/meta`, `/api/alerts/export`, `/api/alerts/<id>`, acknowledge and resolve actions |
| analysis | `/traffic`, `/ip-intelligence`, `/history`, traffic, IP and history APIs and CSV exports, `DELETE /api/history` (requires confirmation) |
| models | `/models`, dataset list, upload, synthetic creation, profile, training start and status, model list, detail, activation, deletion, dataset analysis |
| settings | `/settings`, `GET` and `POST /api/settings`, `/api/settings/reset` |

**Security measures implemented.** Upload extension and size limits and a CSV readability check before a file is kept; `secure_filename` and basename-only dataset names with a real-path check against the dataset folder; parameterised SQL everywhere; spreadsheet-formula neutralisation in CSV exports; HTML escaping in the front-end; input validation on settings and training requests; safe shutdown of capture threads; and no payload capture. The server binds to `127.0.0.1` by default. The application has no login system and is meant for local single-user use.

# 16. Dashboard and User Interface

The interface uses a dark navy and charcoal theme with red, orange, yellow and green status colours. A top bar permanently shows the current data source (Idle, Live capture or Demo simulation), the monitoring status and whether updates are pushed or polled. While demo mode is active a banner states that traffic and alerts are simulated.

| Page | Contents |
|---|---|
| Dashboard | Status, interface, packets, flows, threats, critical alerts, packet rate, throughput, duration, protocol and attack distribution, traffic timeline, top source IPs, top ports, recent alerts |
| Traffic Explorer | Paged table with search and protocol, IP, threat, severity and time filters, flow details and CSV export |
| Live Monitoring | Mode and interface selection, start, pause, resume, stop, clear, live feed, active flows, rule status |
| Alerts Center | Counts, filters, sorting, detail view with score breakdown, acknowledge, resolve, CSV export |
| IP Intelligence | Local per-IP statistics and related alerts; no external lookups |
| ML Models | Dataset selection and preview, training configuration, job progress, model comparison and detail, live activation, dataset analysis |
| History | Past sessions, their alerts, analysis history, export, clear with confirmation |
| Settings | Validated thresholds, timeouts, severity bands, refresh and sound options, rule toggles |
| About | Project description and usage notes |

Charts use Chart.js and real-time delivery uses Socket.IO, both loaded from a CDN, so the browser needs internet access for charts and push updates.

# 17. Database Design

SQLite is used through Python's `sqlite3` module in WAL mode. The schema is in `database/schema.sql` and is created automatically at start-up.

| Table | Purpose | Key columns |
|---|---|---|
| `sessions` | One row per monitoring session | mode, interface, start and end time, status, totals |
| `traffic` | Packet metadata summaries (bounded by a setting) | session, timestamp, addresses, ports, protocol, size, flags, flow id |
| `flows` | Completed flows | flow id, endpoints, start and end time, JSON features, category, severity, score, source |
| `alerts` | Detections | category, method, severity, score, confidence, explanation, reasons (JSON), recommendation, status, acknowledge and resolve times, simulated flag |
| `models` | Saved model metadata | id, algorithm, dataset, synthetic flag, metrics and metadata (JSON) |
| `analysis_history` | Training and dataset analysis log | time, kind, dataset, model, summary |
| `settings` | Persisted configuration | key and JSON value |

Indexes exist on timestamps, sessions, addresses and flow ids to keep paged queries fast. Trained model files are stored with joblib in `trained_models/`, referenced by id. Sessions interrupted by a crash are marked as interrupted on the next start.

# 18. Testing and Results

An automated suite of 68 tests written with pytest (67 passed and 1 skipped in the last full run in the development environment). The skipped test checks Scapy packet parsing and is skipped automatically when Scapy is not installed. The tests use clearly synthetic data only.

| Area | What is checked |
|---|---|
| Packet metadata and flows | TCP flag parsing, protocol guessing, two-way flow aggregation, feature values, feature-name schema, flow expiry, bounded flow table |
| Detection | Port scan, SYN flood, traffic flood, repeated connections, DNS anomaly and suspicious ports detected (the volume anomaly rule has no dedicated automated test); no alert on normal browsing; configurable thresholds; disabled rules; score explanation, cap and severity bands; category normalisation |
| ML pipeline | Synthetic data generation, cleaning of duplicates, infinite and missing values, held-out evaluation, input validation, binary mode, model saving, loading and prediction, rejection of incompatible features, live compatibility, synthetic-model restriction, path traversal rejection, imbalance note |
| Database | Table creation, settings save, validation and persistence, severity band order, alert insert, filter, acknowledge and resolve, SQL injection attempt, CSV formula neutralisation, persistence after reconnect |
| Routes | All nine pages, error handling, settings API, alert actions and export, upload validation, dataset profile, training job end to end, analysis, activation, deletion, monitoring controls, clean failure of live mode without capture, history clear confirmation |

**Manual verification performed in the development environment.** The application was started and every page and API endpoint answered; a demo session was run and produced rule-based and ML alerts with score reasons; alerts, traffic and settings were still present after restarting the server; CSV exports were generated; the pages were opened in a headless browser with no JavaScript errors, including with live demo data, alert details, filtering and the IP lookup. One bug found during this final check (a lone `-` in a CSV export being altered by the spreadsheet-formula protection) was fixed and covered by a test.

**Not verified in the development environment** (see Limitations): live packet capture with Scapy and Npcap on Windows, Socket.IO push updates, actual chart rendering (the page scripts were exercised with a stand-in for Chart.js, which checks the logic but not the drawing), and any result on real datasets.

# 19. Limitations

- Live capture, Socket.IO delivery and chart drawing could not be tested because the development sandbox had no Scapy, Flask-SocketIO or internet access. They are implemented and have fallbacks, but need confirmation on the target Windows computer.
- No results exist for CICIDS2017, NSL-KDD or real captured traffic. The reported metrics are on synthetic data and are not evidence of real detection performance.
- Public dataset features and live flow features differ. Live ML only works with a model trained on the 18 live features, and such a model should be trained on labelled flows produced by a comparable flow generator; no labelled live dataset is provided.
- Rule thresholds are general defaults and need tuning for each network; false positives (for example from backups or scanners run by administrators) are possible.
- Encrypted traffic can only be analysed through metadata.
- The Python capture loop is suitable for home and lab networks, not for high-speed links.
- There is no authentication; the application is for local use.
- Flow expiry timers differ from the CICFlowMeter tool used for CICIDS2017, so values are not directly comparable.

# 20. Future Scope

- Flow inter-arrival-time and flag-ratio features, and retraining from labelled live sessions.
- PCAP file import for offline analysis.
- Email or webhook notifications and scheduled summary reports.
- User accounts and role-based access.
- Packaging with Docker and a production web server.
- Cross-validation and hyper-parameter search in the training page.
- Comparison with other detectors such as Isolation Forest for unlabelled anomaly detection.

# 21. Conclusion and References

**Conclusion.** The project delivers a working, tested prototype that connects packet metadata, flow analysis, rules, machine learning, scoring, persistence and a dashboard in one understandable application, and it is careful to separate demonstration data from real data and to avoid applying models to features they were not trained on. The rule engine, ML pipeline, database, web interface and demo mode were verified in the development environment. Live capture on Windows, Socket.IO, chart rendering and performance on real datasets remain to be verified on the target machine, and no claim about them is made here. The work gave practical experience of network protocols, flow-based analysis, leak-free machine learning pipelines, evaluation on imbalanced data, web development with Flask and SQLite, input validation and automated testing.

**References**

1. Sharafaldin, I., Lashkari, A. H., and Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP), pp. 108-116.
2. Tavallaee, M., Bagheri, E., Lu, W., and Ghorbani, A. A. (2009). A Detailed Analysis of the KDD CUP 99 Data Set. IEEE Symposium on Computational Intelligence for Security and Defense Applications.
3. Pedregosa, F. et al. (2011). Scikit-learn: Machine Learning in Python. Journal of Machine Learning Research, 12, 2825-2830.
4. Breiman, L. (2001). Random Forests. Machine Learning, 45(1), 5-32.
5. Friedman, J. H. (2001). Greedy Function Approximation: A Gradient Boosting Machine. Annals of Statistics, 29(5), 1189-1232.
6. Scapy documentation. https://scapy.readthedocs.io
7. Flask documentation. https://flask.palletsprojects.com
8. Flask-SocketIO documentation. https://flask-socketio.readthedocs.io
9. Chart.js documentation. https://www.chartjs.org/docs
10. Npcap. https://npcap.com
11. Canadian Institute for Cybersecurity datasets. https://www.unb.ca/cic/datasets
