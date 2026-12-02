import io
import os
import time

import pytest

import config
from ml import dataset_loader
from services import alert_service
from tests.conftest import sample_alert

PAGES = ["/", "/traffic", "/monitoring", "/alerts", "/ip-intelligence", "/models", "/history", "/settings", "/about"]


@pytest.mark.parametrize("path", PAGES)
def test_pages_load(client, path):
    assert client.get(path).status_code == 200


def test_unknown_page_gives_friendly_error(client):
    response = client.get("/missing")
    assert response.status_code == 404
    assert b"Traceback" not in response.data


def test_unknown_api_returns_json_error(client):
    response = client.get("/api/missing")
    assert response.status_code == 404
    assert "error" in response.get_json()


def test_settings_round_trip_and_validation(client):
    assert client.post("/api/settings", json={"flow_timeout": 45}).status_code == 200
    assert client.get("/api/settings").get_json()["settings"]["flow_timeout"] == 45
    bad = client.post("/api/settings", json={"flow_timeout": 1})
    assert bad.status_code == 400
    assert "flow_timeout" in bad.get_json()["fields"]
    assert client.post("/api/settings/reset").get_json()["settings"]["flow_timeout"] == 30


def test_alert_actions_and_export(client):
    alert_id = alert_service.insert_alert(sample_alert())
    assert client.post(f"/api/alerts/{alert_id}/acknowledge").get_json()["status"] == "acknowledged"
    assert client.post(f"/api/alerts/{alert_id}/resolve").get_json()["status"] == "resolved"
    assert client.post(f"/api/alerts/{alert_id}/acknowledge").status_code == 400
    assert client.post("/api/alerts/9999/resolve").status_code == 404
    assert client.post(f"/api/alerts/{alert_id}/explode").status_code == 404
    export = client.get("/api/alerts/export")
    assert export.mimetype == "text/csv"
    assert b"203.0.113.5" in export.data


def test_upload_validation(client, workspace):
    assert client.post("/api/models/datasets/upload").status_code == 400
    wrong = client.post("/api/models/datasets/upload", data={"file": (io.BytesIO(b"x"), "notes.txt")}, content_type="multipart/form-data")
    assert wrong.status_code == 400
    broken = client.post("/api/models/datasets/upload", data={"file": (io.BytesIO(b"onlyonecolumn\n1\n2\n"), "one.csv")}, content_type="multipart/form-data")
    assert broken.status_code == 400
    good = client.post("/api/models/datasets/upload", data={"file": (io.BytesIO(b"a,b,label\n1,2,x\n3,4,y\n"), "../../evil.csv")}, content_type="multipart/form-data")
    assert good.status_code == 201
    saved = good.get_json()["name"]
    assert os.path.exists(os.path.join(config.DATASET_DIR, saved))
    assert not os.path.exists(os.path.join(str(workspace), "evil.csv"))
    assert saved in [d["name"] for d in client.get("/api/models/datasets").get_json()]


def test_dataset_profile_and_traversal(client, workspace):
    name = dataset_loader.save_synthetic_dataset(rows=600)
    profile = client.get(f"/api/models/datasets/{name}/profile").get_json()
    assert profile["synthetic"] is True
    assert profile["label_guess"] == "label"
    assert profile["rows"] == 600
    assert client.get("/api/models/datasets/..%2F..%2Fetc%2Fpasswd/profile").status_code in (400, 404)


def test_training_request_validation(client):
    assert client.post("/api/models/train", json={}).status_code == 400
    assert client.post("/api/models/train", json={"dataset": "x.csv", "label": "label", "algorithms": ["bogus"]}).status_code == 400


def test_training_job_end_to_end(client, workspace):
    name = dataset_loader.save_synthetic_dataset(rows=900)
    response = client.post("/api/models/train", json={"dataset": name, "label": "label", "algorithms": ["decision_tree"], "live_schema": True})
    assert response.status_code == 202
    job_id = response.get_json()["job_id"]
    for _ in range(100):
        status = client.get(f"/api/models/train/{job_id}").get_json()
        if status["status"] != "running":
            break
        time.sleep(0.2)
    assert status["status"] == "done", status
    models = client.get("/api/models").get_json()
    assert len(models) == 1 and models[0]["synthetic"] is True and models[0]["live_compatible"] is True
    model_id = models[0]["id"]
    analysis = client.post("/api/models/analyze", json={"dataset": name, "model_id": model_id}).get_json()
    assert analysis["rows_analyzed"] == 900 and analysis["overlaps_training_data"] is True
    assert client.post(f"/api/models/{model_id}/activate").status_code == 200
    assert client.delete(f"/api/models/{model_id}").status_code == 200
    assert client.get("/api/models").get_json() == []
    assert client.get("/api/settings").get_json()["settings"]["active_model_id"] == ""


def test_monitoring_controls(client):
    assert client.post("/api/monitoring/pause").status_code == 400
    assert client.post("/api/monitoring/start", json={"mode": "bogus"}).status_code == 400
    started = client.post("/api/monitoring/start", json={"mode": "demo"})
    assert started.status_code == 200
    body = started.get_json()
    assert body["simulated"] is True and body["mode_label"] == "Demo simulation"
    assert client.post("/api/monitoring/start", json={"mode": "demo"}).status_code == 400
    assert client.post("/api/monitoring/pause").get_json()["status"] == "paused"
    assert client.post("/api/monitoring/resume").get_json()["status"] == "running"
    time.sleep(1.5)
    assert client.get("/api/monitoring/status").get_json()["packets"] > 0
    assert client.post("/api/monitoring/stop").get_json()["status"] == "stopped"
    sessions = client.get("/api/history/sessions").get_json()
    assert sessions["total"] == 1 and sessions["items"][0]["mode"] == "demo"
    assert client.post("/api/monitoring/clear").status_code == 200


def test_live_mode_fails_cleanly_without_capture(client):
    response = client.post("/api/monitoring/start", json={"mode": "live", "interface": "nonexistent0"})
    if response.status_code == 200:
        client.post("/api/monitoring/stop")
        pytest.skip("packet capture is available here")
    assert response.status_code == 400
    assert "Traceback" not in response.get_json()["error"]


def test_history_clear_needs_confirmation(client):
    alert_service.insert_alert(sample_alert())
    assert client.delete("/api/history", json={}).status_code == 400
    assert client.delete("/api/history", json={"confirm": True}).status_code == 200
    assert client.get("/api/alerts").get_json()["total"] == 0
