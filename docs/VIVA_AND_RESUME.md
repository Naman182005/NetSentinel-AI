# NetSentinel AI: Viva Preparation and Resume Description

## One-minute explanation

NetSentinel AI watches network traffic metadata, groups packets into flows, checks them with adjustable rules and, where compatible, a trained machine learning model, scores each finding from 0 to 100 with reasons, stores alerts in SQLite and shows everything on a Flask dashboard. It has three modes: dataset analysis, live packet capture, and clearly labelled demo simulation.

## Honest status (say this if asked what is verified)

Verified in development: automated tests, all pages and APIs, ML training/saving/loading/prediction on synthetic data, demo monitoring with alerts, persistence after restart, CSV export. Not verified in development: live capture on Windows with Npcap, Socket.IO push, chart drawing, and any result on CICIDS2017 / NSL-KDD. Metrics reported so far are on synthetic data only.

## Questions and answers

1. **What problem does the project solve?** It detects suspicious network behaviour (scans, floods, repeated connection attempts, DNS bursts) from traffic metadata and explains each alert.
2. **Why flows instead of single packets?** Attacks are behaviours across many packets. One packet rarely shows a scan or flood.
3. **What is a flow here?** Packets sharing the same two IP addresses, two ports and protocol, treated the same in both directions. It ends after a timeout or maximum age.
4. **What features do you extract?** 18: duration, packet and byte totals, forward and reverse packets, packet size min, max, mean and standard deviation, packet and byte rates, SYN, ACK, FIN and RST counts, ports, protocol.
5. **Why does live detection use rules by default?** Public datasets have features live capture cannot produce. Feeding mismatched features to a model gives confident nonsense, so a model is only used live if all its features are live features.
6. **What if I train on CICIDS2017?** You can train and analyse datasets, but that model is not activated for live traffic unless it uses only the 18 live features (the "live flow features only" option maps the matching columns).
7. **How do you avoid data leakage?** The split happens first. Imputer, scaler, encoder and selector are inside one pipeline fitted on the training data only. Evaluation uses the untouched test split.
8. **Why not just report accuracy?** Datasets are mostly benign, so a model can be accurate while missing attacks. I use macro F1, balanced accuracy, per-class recall, attack detection rate and false alarm rate.
9. **Which algorithms and why?** Random Forest (robust, feature importances), Decision Tree (explainable), Logistic Regression (linear baseline), Gradient Boosting (strong boosted trees, slower).
10. **What do the reported scores mean?** The only runs were on a synthetic, easily separable dataset, so scores near 100% only show the pipeline works. They are not real-world performance.
11. **How is the threat score calculated?** Highest rule weight, plus intensity above threshold, plus a bonus for multiple rules, plus ML points from model confidence, plus a repeat-activity bonus. Capped at 100. Every alert stores the reasons.
12. **Is it random anywhere?** Only the demo simulator generates traffic randomly. Scoring is deterministic.
13. **How do you stop memory growing forever?** Flow table cap with oldest-eviction, flow and active timeouts, bounded packet queue, pruned sliding windows, and a stored-packet limit.
14. **How do you handle security?** Metadata only (no payloads), upload checks, safe filenames and path checks, parameterised SQL, CSV formula protection, HTML escaping, no stack traces shown, local binding.
15. **Why SQLite?** It is built in, needs no server, and is enough for a single-user tool. Data survives restarts.
16. **How does real-time work?** A worker thread processes packets; Socket.IO pushes statistics and alerts. If Socket.IO is missing the browser polls instead.
17. **Why does Windows need Npcap and administrator rights?** Windows has no built-in raw packet capture interface; Npcap provides it and capture needs elevated permission.
18. **What are the limitations?** Rules need tuning, live ML needs a model trained on live-style flow features, no authentication, Python is too slow for very high speeds, and the live capture / Socket.IO / real-dataset results are unverified.
19. **What would you improve?** Inter-arrival-time features, PCAP import, retraining from labelled live sessions, notifications, authentication, Docker.
20. **What did you learn?** Protocol and flow analysis, building a leak-free ML pipeline, evaluating imbalanced data, Flask and SQLite design, validation, and automated testing.

## Resume description

**NetSentinel AI - Machine Learning-Based Network Intrusion Detection System** (Python, Flask, Scapy, scikit-learn, SQLite, Chart.js)
- Built a defensive monitoring tool that captures packet metadata with Scapy, aggregates flows and detects port scans, SYN floods, traffic floods, repeated connections and DNS anomalies with configurable rules.
- Implemented a leak-free scikit-learn pipeline comparing Random Forest, Decision Tree, Logistic Regression and Gradient Boosting, with held-out evaluation and metrics suited to imbalanced data, and a compatibility check that stops incompatible models scoring live traffic.
- Designed an explainable 0-100 threat score, SQLite persistence and a SOC-style Flask dashboard with alert workflow, traffic explorer, IP analysis and history.
- Wrote an automated pytest suite of 68 tests covering detection, ML, database and routes.

Short version: *Developed an ML-assisted network intrusion detection system with flow analysis, rule-based detection, explainable threat scoring and a real-time Flask dashboard.*
