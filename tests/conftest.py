import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from services import database_service as db


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    datasets = tmp_path / "datasets"
    models = tmp_path / "models"
    datasets.mkdir()
    models.mkdir()
    monkeypatch.setattr(config, "DATASET_DIR", str(datasets))
    monkeypatch.setattr(config, "MODEL_DIR", str(models))
    previous = db.db_path
    db.init_db(str(tmp_path / "test.db"))
    yield tmp_path
    db.db_path = previous


@pytest.fixture
def client(workspace):
    from app import create_app
    from services.monitoring_service import monitor

    app = create_app(str(workspace / "test.db"))
    app.config["TESTING"] = True
    yield app.test_client()
    try:
        monitor.stop()
    except Exception:
        pass


def sample_alert(**overrides):
    alert = {
        "ts": 1000.0,
        "src_ip": "203.0.113.5",
        "dst_ip": "10.0.0.5",
        "src_port": 0,
        "dst_port": 22,
        "protocol": "TCP",
        "category": "Port Scan",
        "detection_method": "Rule-Based Detection",
        "severity": "HIGH",
        "score": 60,
        "confidence": None,
        "explanation": "Test alert built from synthetic test data",
        "reasons": [],
        "recommendation": "Review",
        "flow_id": None,
        "simulated": True,
    }
    alert.update(overrides)
    return alert
