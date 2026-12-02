from collections import defaultdict, deque

from core.feature_extractor import extract_features
from core.rule_engine import RuleEngine
from core.threat_scoring import RULE_WEIGHTS, bands_from_settings, display_category, recommendation_for, score_threat
from ml import model_manager, predict

ML_MIN_CONFIDENCE = 0.8
DISCLAIMER = "These are indicators of suspicious behaviour, not confirmation of an attack."


class DetectionEngine:
    def __init__(self, settings, simulated=False):
        self.simulated = simulated
        self.rules = RuleEngine(settings)
        self.no_reply = defaultdict(lambda: deque(maxlen=30))
        self.ml_alerted = {}
        self.model = None
        self.ml_reason = ""
        self.apply_settings(settings)

    def apply_settings(self, settings):
        self.rules.apply_settings(settings)
        self.bands = bands_from_settings(settings)
        self.min_score = int(settings["alert_threshold"])
        self.cooldown = float(settings["alert_cooldown"])
        self.model, self.ml_reason = model_manager.active_model_for(settings, self.simulated)

    def ml_status(self):
        if not self.model:
            return {"active": False, "reason": self.ml_reason}
        row = self.model["row"]
        return {
            "active": True,
            "model_id": row["id"],
            "algorithm": row["algorithm"],
            "dataset_name": row["dataset_name"],
            "synthetic": row["synthetic"],
        }

    def add_packet(self, record):
        self.rules.add_packet(record)

    def flow_anomaly(self, src):
        history = self.no_reply.get(src)
        if history and len(history) >= 5:
            silent = sum(history)
            if silent / len(history) >= 0.8:
                return f"{silent} of the last {len(history)} flows from this source received no reply"
        return None

    def evaluate(self, now, prior_lookup):
        groups = defaultdict(list)
        for indicator in self.rules.evaluate(now):
            groups[indicator["src_ip"]].append(indicator)
        alerts = []
        for src, items in groups.items():
            result = score_threat(
                indicators=items,
                prior_alerts=prior_lookup(src),
                flow_anomaly=self.flow_anomaly(src),
                bands=self.bands,
            )
            if result["score"] >= self.min_score:
                alerts.append(self.rule_alert(items, result, now))
        return alerts

    def rule_alert(self, items, result, now):
        primary = max(items, key=lambda i: RULE_WEIGHTS.get(i["rule"], 20))
        explanation = " ".join(i["description"] for i in items) + " " + DISCLAIMER
        return {
            "ts": now,
            "src_ip": primary["src_ip"],
            "dst_ip": primary["dst_ip"],
            "src_port": primary["src_port"],
            "dst_port": primary["dst_port"],
            "protocol": primary["protocol"],
            "category": primary["category"],
            "detection_method": "Rule-Based Detection",
            "severity": result["severity"],
            "score": result["score"],
            "confidence": None,
            "explanation": explanation,
            "reasons": result["reasons"],
            "recommendation": recommendation_for(primary["category"]),
            "flow_id": None,
            "simulated": self.simulated,
            "packets": sum(i.get("packets", 0) for i in items),
            "rules": [i["rule"] for i in items],
        }

    def classify_flows(self, flows, now, prior_lookup):
        for flow in flows:
            self.no_reply[flow.src_ip].append(flow.bwd_packets == 0)
        if len(self.no_reply) > 5000:
            self.no_reply.clear()
        if not self.model or not flows:
            return [], []
        rows = [extract_features(f) for f in flows]
        try:
            predictions = predict.predict_flows(self.model["bundle"], rows)
        except predict.PredictionError as e:
            self.ml_reason = str(e)
            self.model = None
            return [], []

        alerts = []
        flagged = []
        row = self.model["row"]
        for flow, prediction in zip(flows, predictions):
            if not prediction["is_attack"] or prediction["confidence"] < ML_MIN_CONFIDENCE:
                continue
            prior = prior_lookup(flow.src_ip)
            result = score_threat(ml=prediction, prior_alerts=prior, bands=self.bands)
            flagged.append({"flow": flow, "prediction": prediction, "result": result})
            key = (flow.src_ip, prediction["label"])
            if now - self.ml_alerted.get(key, 0) < self.cooldown or result["score"] < self.min_score:
                continue
            self.ml_alerted[key] = now
            alerts.append(self.ml_alert(flow, prediction, result, row, now))
        if len(self.ml_alerted) > 5000:
            self.ml_alerted.clear()
        return alerts, flagged

    def ml_alert(self, flow, prediction, result, row, now):
        note = " The model was trained on synthetic demo data." if row["synthetic"] else ""
        explanation = (
            f"{row['algorithm']} (trained on {row['dataset_name']}) classified this flow as '{prediction['label']}' "
            f"with {prediction['confidence'] * 100:.0f}% confidence.{note} A model prediction is a statistical estimate and should be verified."
        )
        return {
            "ts": now,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "category": display_category(prediction["label"]),
            "detection_method": "ML Detection",
            "severity": result["severity"],
            "score": result["score"],
            "confidence": prediction["confidence"],
            "explanation": explanation,
            "reasons": result["reasons"],
            "recommendation": recommendation_for(prediction["label"]),
            "flow_id": flow.flow_id,
            "simulated": self.simulated,
            "packets": flow.packets,
            "rules": [],
        }
