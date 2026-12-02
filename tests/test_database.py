import sqlite3

from tests.conftest import sample_alert
from services import alert_service, database_service as db


def test_schema_creates_expected_tables(workspace):
    names = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"alerts", "settings", "models", "sessions", "analysis_history"} <= names


def test_settings_default_save_and_persist(workspace):
    assert db.get_settings()["port_scan_ports"] == 20
    saved, errors = db.save_settings({"port_scan_ports": 35})
    assert not errors and saved["port_scan_ports"] == 35
    db.init_db()
    assert db.get_settings()["port_scan_ports"] == 35


def test_invalid_settings_are_rejected(workspace):
    saved, errors = db.save_settings({"port_scan_ports": 1, "suspicious_ports": "abc"})
    assert saved is None
    assert "port_scan_ports" in errors and "suspicious_ports" in errors
    assert db.get_settings()["port_scan_ports"] == 20


def test_severity_bands_must_ascend(workspace):
    saved, errors = db.save_settings({"sev_medium": 60, "sev_high": 50, "sev_critical": 80})
    assert saved is None and errors


def test_reset_restores_defaults(workspace):
    db.save_settings({"flow_timeout": 90})
    assert db.reset_settings()["flow_timeout"] == 30


def test_alert_insert_and_filter(workspace):
    alert_service.insert_alert(sample_alert(severity="CRITICAL", score=90))
    alert_service.insert_alert(sample_alert(severity="LOW", score=10, src_ip="198.51.100.1"))
    assert alert_service.list_alerts({})["total"] == 2
    assert alert_service.list_alerts({"severity": "CRITICAL"})["total"] == 1
    assert alert_service.list_alerts({"q": "198.51.100"})["total"] == 1


def test_alert_acknowledge_and_resolve(workspace):
    alert_id = alert_service.insert_alert(sample_alert())
    assert alert_service.set_status(alert_id, "acknowledged")["status"] == "acknowledged"
    assert alert_service.set_status(alert_id, "resolved")["status"] == "resolved"
    counts = alert_service.counts()
    assert counts["resolved"] == 1 and counts["open"] == 0


def test_resolved_alert_cannot_be_reacknowledged(workspace):
    alert_id = alert_service.insert_alert(sample_alert())
    alert_service.set_status(alert_id, "resolved")
    try:
        alert_service.set_status(alert_id, "acknowledged")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_unknown_alert_raises(workspace):
    try:
        alert_service.set_status(9999, "resolved")
    except KeyError:
        return
    raise AssertionError("expected KeyError")


def test_search_text_cannot_inject_sql(workspace):
    alert_service.insert_alert(sample_alert())
    result = alert_service.list_alerts({"q": "'; DROP TABLE alerts; --"})
    assert result["total"] == 0
    assert alert_service.list_alerts({})["total"] == 1


def test_csv_export_neutralises_spreadsheet_formulas():
    assert db.csv_cell("=HYPERLINK(1)").startswith("'")
    assert db.csv_cell("normal") == "normal"
    assert db.csv_cell("-") == "-"
    assert db.csv_cell("-cmd").startswith("'")
    lines = "".join(db.csv_stream(["a", "b"], [{"a": "=1+1", "b": 5}])).splitlines()
    assert lines[0] == "a,b" and lines[1] == "'=1+1,5"


def test_data_survives_reconnect(workspace):
    alert_service.insert_alert(sample_alert())
    db.init_db()
    conn = sqlite3.connect(db.db_path)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    conn.close()
