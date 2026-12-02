import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_DIR = os.path.join(BASE_DIR, "datasets")
MODEL_DIR = os.path.join(BASE_DIR, "trained_models")
LOG_DIR = os.path.join(BASE_DIR, "logs")
DB_PATH = os.path.join(BASE_DIR, "netsentinel.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "database", "schema.sql")

HOST = os.environ.get("NETSENTINEL_HOST", "127.0.0.1")
PORT = int(os.environ.get("NETSENTINEL_PORT", "5000"))
SECRET_KEY = os.environ.get("NETSENTINEL_SECRET", os.urandom(24).hex())

MAX_UPLOAD_MB = 512
ALLOWED_UPLOAD_EXTENSIONS = {".csv"}

PACKET_QUEUE_SIZE = 20000
TIMELINE_POINTS = 120
LIVE_FEED_SIZE = 60

DEFAULT_SETTINGS = {
    "rule_window": 10,
    "port_scan_ports": 20,
    "syn_flood_syn": 150,
    "syn_ack_ratio": 3.0,
    "packet_rate_threshold": 800,
    "byte_rate_threshold": 5000000,
    "connection_attempts": 30,
    "dns_rate_threshold": 60,
    "volume_spike_factor": 3.0,
    "suspicious_ports": "23,445,3389,4444,5900,6667",
    "flow_timeout": 30,
    "active_timeout": 120,
    "max_flows": 5000,
    "alert_threshold": 25,
    "alert_cooldown": 30,
    "refresh_interval": 2,
    "auto_refresh": True,
    "alert_sound": False,
    "sound_min_severity": "HIGH",
    "capture_filter": "ip",
    "store_packets": True,
    "max_stored_packets": 200000,
    "ml_live_enabled": True,
    "active_model_id": "",
    "sev_medium": 25,
    "sev_high": 50,
    "sev_critical": 75,
    "disabled_rules": "",
}

SETTING_RULES = {
    "rule_window": ("int", 2, 300),
    "port_scan_ports": ("int", 3, 5000),
    "syn_flood_syn": ("int", 10, 1000000),
    "syn_ack_ratio": ("float", 1.0, 1000.0),
    "packet_rate_threshold": ("int", 10, 10000000),
    "byte_rate_threshold": ("int", 1000, 10000000000),
    "connection_attempts": ("int", 3, 100000),
    "dns_rate_threshold": ("int", 5, 100000),
    "volume_spike_factor": ("float", 1.5, 100.0),
    "suspicious_ports": ("ports", None, None),
    "flow_timeout": ("int", 5, 600),
    "active_timeout": ("int", 30, 3600),
    "max_flows": ("int", 100, 100000),
    "alert_threshold": ("int", 0, 100),
    "alert_cooldown": ("int", 0, 3600),
    "refresh_interval": ("int", 1, 30),
    "auto_refresh": ("bool", None, None),
    "alert_sound": ("bool", None, None),
    "sound_min_severity": ("choice", ["LOW", "MEDIUM", "HIGH", "CRITICAL"], None),
    "capture_filter": ("filter", None, None),
    "store_packets": ("bool", None, None),
    "max_stored_packets": ("int", 1000, 5000000),
    "ml_live_enabled": ("bool", None, None),
    "active_model_id": ("text", None, None),
    "sev_medium": ("int", 1, 98),
    "sev_high": ("int", 2, 99),
    "sev_critical": ("int", 3, 100),
    "disabled_rules": ("rules", None, None),
}

RULE_NAMES = {
    "port_scan": "Port scan indicators",
    "syn_flood": "SYN flood indicators",
    "traffic_flood": "Traffic flood indicators",
    "repeated_connections": "Repeated connection attempts",
    "dns_anomaly": "DNS anomalies",
    "volume_anomaly": "Traffic volume anomalies",
    "suspicious_port": "Suspicious port activity",
}

DEFAULT_BANDS = (25, 50, 75)
