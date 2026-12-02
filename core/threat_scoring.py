import math

import config

RULE_WEIGHTS = {
    "port_scan": 45,
    "syn_flood": 55,
    "traffic_flood": 45,
    "repeated_connections": 35,
    "dns_anomaly": 30,
    "volume_anomaly": 30,
    "suspicious_port": 20,
}

RECOMMENDATIONS = {
    "Port Scan": "Verify whether the source is an authorized scanner. If not, block or rate-limit the source at the firewall and review exposed services.",
    "SYN Flood": "Check server connection backlog, enable SYN cookies, and apply rate limiting or upstream filtering for the sources involved.",
    "Traffic Flood": "Identify the process or host generating the traffic, apply rate limits, and confirm whether the transfer is expected.",
    "Repeated Connections": "Review authentication logs on the target service, consider account lockout or fail2ban-style blocking for the source.",
    "DNS Anomaly": "Inspect the host for unwanted software, review DNS logs for unusual domains, and consider DNS filtering.",
    "Volume Anomaly": "Compare with expected workloads (backups, updates). Find the top talkers in Traffic Explorer and confirm the spike is legitimate.",
    "Suspicious Port": "Confirm the service on this port is required. Close or firewall the port if it is not in use.",
    "Suspicious Flow": "Review the flow details in Traffic Explorer and confirm whether the hosts involved are expected to communicate this way.",
    "ML Detection": "Review the flagged traffic and correlate with host logs. Treat as a lead for investigation, not a confirmed incident.",
}


def bands_from_settings(settings):
    return (int(settings["sev_medium"]), int(settings["sev_high"]), int(settings["sev_critical"]))


def severity_for(score, bands=config.DEFAULT_BANDS):
    medium, high, critical = bands
    if score >= critical:
        return "CRITICAL"
    if score >= high:
        return "HIGH"
    if score >= medium:
        return "MEDIUM"
    return "LOW"


KNOWN_CATEGORIES = {name.lower().replace(" ", ""): name for name in RECOMMENDATIONS if name != "ML Detection"}


def display_category(label):
    key = str(label).lower().replace(" ", "").replace("_", "").replace("-", "")
    return KNOWN_CATEGORIES.get(key, str(label))


def recommendation_for(category):
    return RECOMMENDATIONS.get(display_category(category), RECOMMENDATIONS["ML Detection"])


def score_threat(indicators=None, ml=None, prior_alerts=0, flow_anomaly=None, bands=config.DEFAULT_BANDS):
    indicators = indicators or []
    reasons = []
    rule_points = []

    for ind in indicators:
        base = RULE_WEIGHTS.get(ind["rule"], 20)
        ratio = max(float(ind.get("ratio", 1.0)), 1.0)
        intensity = min(25, round(12 * math.log2(ratio))) if ratio > 1 else 0
        points = base + intensity
        rule_points.append(points)
        detail = f"{ind['category']}: observed {ind['value']:,} vs threshold {ind['threshold']:,}"
        reasons.append({"signal": f"Rule: {ind['rule']}", "points": base, "detail": detail})
        if intensity:
            reasons.append({"signal": "Intensity", "points": intensity, "detail": f"{ratio:.1f}x above threshold"})

    score = max(rule_points) if rule_points else 0
    if len(rule_points) > 1:
        bonus = min(20, 10 * (len(rule_points) - 1))
        score += bonus
        reasons.append({"signal": "Multiple indicators", "points": bonus, "detail": f"{len(rule_points)} rules triggered together"})

    if ml and ml.get("is_attack"):
        confidence = float(ml.get("confidence") or 0.5)
        ml_points = round(30 + 30 * confidence)
        if rule_points:
            ml_points = round(ml_points / 2)
        score += ml_points
        reasons.append({
            "signal": "ML prediction",
            "points": ml_points,
            "detail": f"Model predicted '{ml['label']}' with {confidence * 100:.0f}% confidence",
        })

    if prior_alerts > 0 and score > 0:
        repeat = min(15, 5 * prior_alerts)
        score += repeat
        reasons.append({"signal": "Repeated activity", "points": repeat, "detail": f"{prior_alerts} earlier alert(s) from this source in the last 10 minutes"})

    if flow_anomaly and score > 0:
        points = 10
        score += points
        reasons.append({"signal": "Flow anomaly", "points": points, "detail": flow_anomaly})

    score = int(max(0, min(100, score)))
    return {"score": score, "severity": severity_for(score, bands), "reasons": reasons}
