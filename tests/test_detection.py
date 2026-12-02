import config
from core.packet_analyzer import make_record
from core.rule_engine import RuleEngine
from core.threat_scoring import display_category, recommendation_for, score_threat, severity_for


def settings(**overrides):
    values = dict(config.DEFAULT_SETTINGS)
    values.update(overrides)
    return values


def syn(ts, src, dst, dport, sport=40000):
    return make_record(ts, src, dst, "TCP", 60, sport, dport, "S")


def categories(engine):
    return {item["category"] for item in engine.evaluate()}


def test_port_scan_detected():
    engine = RuleEngine(settings())
    for i in range(40):
        engine.add_packet(syn(1000 + i * 0.05, "203.0.113.5", "10.0.0.5", 1 + i))
    assert "Port Scan" in categories(engine)


def test_port_scan_threshold_is_configurable():
    engine = RuleEngine(settings(port_scan_ports=100))
    for i in range(40):
        engine.add_packet(syn(1000 + i * 0.05, "203.0.113.5", "10.0.0.5", 1 + i))
    assert "Port Scan" not in categories(engine)


def test_normal_browsing_raises_no_indicators():
    engine = RuleEngine(settings())
    for i in range(30):
        engine.add_packet(make_record(1000 + i * 0.3, "10.0.0.20", "93.184.216.34", "TCP", 500, 50000, 443, "A"))
    assert engine.evaluate() == []


def test_syn_flood_detected():
    engine = RuleEngine(settings())
    for i in range(300):
        engine.add_packet(syn(1000 + i * 0.01, f"198.51.100.{i % 250}", "10.0.0.10", 80, 30000 + i))
    assert "SYN Flood" in categories(engine)


def test_repeated_connection_attempts_detected():
    engine = RuleEngine(settings())
    for i in range(45):
        engine.add_packet(syn(1000 + i * 0.1, "203.0.113.9", "10.0.0.8", 22, 40000 + i))
    assert "Repeated Connections" in categories(engine)


def test_dns_anomaly_detected():
    engine = RuleEngine(settings())
    for i in range(100):
        engine.add_packet(make_record(1000 + i * 0.05, "10.0.0.31", "10.0.0.2", "UDP", 80, 50000 + i, 53, dns_query=True))
    assert "DNS Anomaly" in categories(engine)


def test_suspicious_port_detected():
    engine = RuleEngine(settings())
    engine.add_packet(syn(1000, "203.0.113.7", "10.0.0.9", 4444))
    assert "Suspicious Port" in categories(engine)


def test_disabled_rule_is_skipped():
    engine = RuleEngine(settings(disabled_rules="port_scan"))
    for i in range(40):
        engine.add_packet(syn(1000 + i * 0.05, "203.0.113.5", "10.0.0.5", 1 + i))
    assert "Port Scan" not in categories(engine)


def test_score_without_signals_is_low():
    result = score_threat()
    assert result["score"] == 0
    assert result["severity"] == "LOW"


def test_score_explains_its_reasons():
    engine = RuleEngine(settings())
    for i in range(40):
        engine.add_packet(syn(1000 + i * 0.05, "203.0.113.5", "10.0.0.5", 1 + i))
    result = score_threat(engine.evaluate())
    assert 0 < result["score"] <= 100
    assert any(r["signal"].startswith("Rule") for r in result["reasons"])


def test_ml_prediction_adds_points_and_reason():
    base = score_threat()
    with_ml = score_threat(ml={"is_attack": True, "label": "DoS", "confidence": 0.9})
    assert with_ml["score"] > base["score"]
    assert any(r["signal"] == "ML prediction" for r in with_ml["reasons"])


def test_score_is_capped_at_100():
    indicators = [{"rule": "syn_flood", "category": "SYN Flood", "value": 1e6, "threshold": 1, "ratio": 1e6}] * 6
    assert score_threat(indicators, ml={"is_attack": True, "label": "DoS", "confidence": 1.0}, prior_alerts=10)["score"] == 100


def test_default_severity_bands():
    assert severity_for(0) == "LOW"
    assert severity_for(24) == "LOW"
    assert severity_for(25) == "MEDIUM"
    assert severity_for(49) == "MEDIUM"
    assert severity_for(50) == "HIGH"
    assert severity_for(74) == "HIGH"
    assert severity_for(75) == "CRITICAL"
    assert severity_for(100) == "CRITICAL"


def test_category_names_are_normalised():
    assert display_category("PortScan") == "Port Scan"
    assert display_category("DoS") == "DoS"
    assert "scanner" in recommendation_for("PortScan").lower()


def test_traffic_flood_detected():
    engine = RuleEngine(settings())
    for i in range(20000):
        engine.add_packet(make_record(1000 + i * 0.0005, "203.0.113.50", "10.0.0.10", "UDP", 1200, 40000, 9999))
    assert "Traffic Flood" in categories(engine)


def test_light_traffic_is_not_a_flood():
    engine = RuleEngine(settings())
    for i in range(100):
        engine.add_packet(make_record(1000 + i * 0.1, "10.0.0.20", "10.0.0.10", "UDP", 200, 40000, 9999))
    assert "Traffic Flood" not in categories(engine)
