import json
import os
import re
import time

import joblib

import config
from core.feature_extractor import LIVE_FEATURES
from services import database_service as db

MODEL_ID_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{3,80}$")
_cache = {}


def model_path(model_id):
    if not MODEL_ID_PATTERN.match(str(model_id or "")):
        raise ValueError("Invalid model id")
    return os.path.join(config.MODEL_DIR, f"{model_id}.joblib")


def save_model(model_id, pipeline, metadata, metrics):
    os.makedirs(config.MODEL_DIR, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "metadata": metadata}, model_path(model_id))
    db.execute(
        "INSERT OR REPLACE INTO models(id, algorithm, dataset_name, synthetic, created_at, metrics, metadata) VALUES(?,?,?,?,?,?,?)",
        (
            model_id,
            metadata["algorithm"],
            metadata["dataset_name"],
            1 if metadata["synthetic"] else 0,
            metadata["trained_at"],
            json.dumps(metrics),
            json.dumps(metadata),
        ),
    )


def load_model(model_id):
    if model_id in _cache:
        return _cache[model_id]
    path = model_path(model_id)
    if not os.path.isfile(path):
        raise FileNotFoundError("Model file not found")
    bundle = joblib.load(path)
    _cache.clear()
    _cache[model_id] = bundle
    return bundle


def _parse(row):
    row["metrics"] = json.loads(row["metrics"] or "{}")
    row["metadata"] = json.loads(row["metadata"] or "{}")
    row["synthetic"] = bool(row["synthetic"])
    return row


def list_models():
    return [_parse(r) for r in db.query("SELECT * FROM models ORDER BY created_at DESC")]


def get_model(model_id):
    row = db.query_one("SELECT * FROM models WHERE id = ?", (model_id,))
    return _parse(row) if row else None


def delete_model(model_id):
    path = model_path(model_id)
    db.execute("DELETE FROM models WHERE id = ?", (model_id,))
    _cache.pop(model_id, None)
    if os.path.isfile(path):
        os.remove(path)
    if db.get_settings().get("active_model_id") == model_id:
        db.save_settings({"active_model_id": ""})


def live_compatibility(metadata):
    features = metadata.get("features", [])
    unknown = [f for f in features if f not in LIVE_FEATURES]
    if unknown:
        return False, f"Model uses features that live flow tracking does not produce: {', '.join(unknown[:5])}"
    if metadata.get("categorical_features"):
        return False, "Model uses categorical features that live flows do not provide"
    return True, ""


def active_model_for(settings, simulated):
    if not settings.get("ml_live_enabled"):
        return None, "Live ML detection is switched off in settings"
    model_id = settings.get("active_model_id")
    if not model_id:
        return None, "No active model selected"
    row = get_model(model_id)
    if not row:
        return None, "Active model no longer exists"
    ok, reason = live_compatibility(row["metadata"])
    if not ok:
        return None, reason
    if row["synthetic"] and not simulated:
        return None, "Model was trained on synthetic data and is only used in demo simulation"
    try:
        bundle = load_model(model_id)
    except Exception as e:
        return None, f"Model could not be loaded: {e}"
    return {"id": model_id, "row": row, "bundle": bundle}, ""


def summary(row):
    meta = row["metadata"]
    return {
        "id": row["id"],
        "algorithm": row["algorithm"],
        "dataset_name": row["dataset_name"],
        "synthetic": row["synthetic"],
        "trained_at": row["created_at"],
        "classes": meta.get("classes", []),
        "live_compatible": live_compatibility(meta)[0],
        "age_seconds": int(time.time() - row["created_at"]),
    }
