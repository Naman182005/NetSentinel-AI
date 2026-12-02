import os

import pandas as pd
from flask import Blueprint, jsonify, render_template, request
from werkzeug.utils import secure_filename

import config
from ml import dataset_loader, model_manager, predict, train
from routes.common import fail
from services import database_service as db
from services.monitoring_service import monitor

bp = Blueprint("models", __name__)


@bp.route("/models")
def models_page():
    return render_template("models.html")


@bp.route("/api/models/datasets")
def datasets():
    return jsonify(dataset_loader.list_datasets())


def validate_upload(path):
    try:
        sample = pd.read_csv(path, nrows=50, encoding_errors="strict", low_memory=False)
    except Exception:
        raise ValueError("The file could not be read as a CSV table")
    if sample.shape[1] < 2 or sample.empty:
        raise ValueError("The CSV needs at least two columns and one data row")


@bp.route("/api/models/datasets/upload", methods=["POST"])
def upload():
    file = request.files.get("file")
    if not file or not file.filename:
        return fail("Choose a CSV file to upload")
    name = secure_filename(file.filename)
    if os.path.splitext(name)[1].lower() not in config.ALLOWED_UPLOAD_EXTENSIONS:
        return fail("Only .csv files are accepted")
    base = os.path.splitext(name)[0] or "dataset"
    if base.upper().startswith("SYNTHETIC_"):
        base = "upload_" + base
    final = os.path.join(config.DATASET_DIR, base + ".csv")
    counter = 1
    while os.path.exists(final):
        final = os.path.join(config.DATASET_DIR, f"{base}_{counter}.csv")
        counter += 1
    partial = final + ".part"
    try:
        file.save(partial)
        validate_upload(partial)
        os.replace(partial, final)
    except ValueError as e:
        if os.path.exists(partial):
            os.remove(partial)
        return fail(str(e))
    except Exception:
        if os.path.exists(partial):
            os.remove(partial)
        raise
    return jsonify({"name": os.path.basename(final)}), 201


@bp.route("/api/models/datasets/synthetic", methods=["POST"])
def synthetic():
    name = dataset_loader.save_synthetic_dataset()
    return jsonify({"name": name}), 201


@bp.route("/api/models/datasets/<name>/profile")
def profile(name):
    try:
        path = dataset_loader.safe_dataset_path(name)
        df, info = dataset_loader.load_csv(path, max_rows=20000)
    except (ValueError, FileNotFoundError) as e:
        return fail(str(e), 404 if isinstance(e, FileNotFoundError) else 400)
    except Exception:
        return fail("The dataset could not be parsed")
    data = dataset_loader.profile(df, info)
    data["name"] = name
    data["synthetic"] = name.startswith("SYNTHETIC_")
    return jsonify(data)


def parse_training_request(data):
    algorithms = data.get("algorithms") or []
    if not isinstance(algorithms, list) or not algorithms or any(a not in train.ALGORITHMS for a in algorithms):
        raise ValueError("Select at least one valid algorithm")
    dataset = str(data.get("dataset", ""))
    dataset_loader.safe_dataset_path(dataset)
    label = str(data.get("label", "")).strip()
    if not label:
        raise ValueError("Choose the label column")
    features = data.get("features") or None
    if features is not None and (not isinstance(features, list) or not all(isinstance(f, str) for f in features)):
        raise ValueError("Features must be a list of column names")
    try:
        test_size = float(data.get("test_size", 0.2))
        max_rows = int(data.get("max_rows") or 200000)
        k_best = int(data["k_best"]) if data.get("k_best") else None
    except (TypeError, ValueError):
        raise ValueError("Test size, row limit and feature count must be numbers")
    if not 0.05 <= test_size <= 0.5:
        raise ValueError("Test size must be between 0.05 and 0.5")
    if not 1000 <= max_rows <= 2000000:
        raise ValueError("Row limit must be between 1,000 and 2,000,000")
    if k_best is not None and not 1 <= k_best <= 500:
        raise ValueError("Feature count must be between 1 and 500")
    return {
        "dataset": dataset,
        "label": dataset_loader.normalize_name(label),
        "algorithms": algorithms,
        "features": features,
        "binary": bool(data.get("binary")),
        "test_size": test_size,
        "max_rows": max_rows,
        "load_rows": max_rows,
        "k_best": k_best,
        "live_schema": bool(data.get("live_schema")),
        "save": data.get("save", True) is not False,
    }


@bp.route("/api/models/train", methods=["POST"])
def start_training():
    try:
        params = parse_training_request(request.get_json(silent=True) or {})
        job_id = train.start_training_job(params)
    except (ValueError, FileNotFoundError) as e:
        return fail(str(e))
    except RuntimeError as e:
        return fail(str(e), 409)
    return jsonify({"job_id": job_id}), 202


@bp.route("/api/models/train/<job_id>")
def training_status(job_id):
    status = train.job_status(job_id)
    if not status:
        return fail("Training job not found", 404)
    return jsonify(status)


@bp.route("/api/models/train/<job_id>/save/<model_id>", methods=["POST"])
def save_trained(job_id, model_id):
    try:
        train.save_pending(job_id, model_id)
    except KeyError as e:
        return fail(str(e.args[0]), 404)
    return jsonify({"saved": model_id})


@bp.route("/api/models")
def list_models():
    settings = db.get_settings()
    rows = model_manager.list_models()
    for row in rows:
        row["live_compatible"], row["live_reason"] = model_manager.live_compatibility(row["metadata"])
        row["active"] = row["id"] == settings["active_model_id"]
    return jsonify(rows)


@bp.route("/api/models/<model_id>")
def model_detail(model_id):
    try:
        row = model_manager.get_model(model_id)
    except ValueError as e:
        return fail(str(e))
    if not row:
        return fail("Model not found", 404)
    row["live_compatible"], row["live_reason"] = model_manager.live_compatibility(row["metadata"])
    return jsonify(row)


@bp.route("/api/models/<model_id>/activate", methods=["POST"])
def activate(model_id):
    row = model_manager.get_model(model_id) if model_manager.MODEL_ID_PATTERN.match(model_id) else None
    if not row:
        return fail("Model not found", 404)
    ok, reason = model_manager.live_compatibility(row["metadata"])
    if not ok:
        return fail(f"This model cannot score live traffic. {reason}")
    settings, _ = db.save_settings({"active_model_id": model_id})
    monitor.apply_settings(settings)
    return jsonify({"active": model_id, "synthetic": row["synthetic"]})


@bp.route("/api/models/deactivate", methods=["POST"])
def deactivate():
    settings, _ = db.save_settings({"active_model_id": ""})
    monitor.apply_settings(settings)
    return jsonify({"active": ""})


@bp.route("/api/models/<model_id>", methods=["DELETE"])
def delete(model_id):
    try:
        if not model_manager.get_model(model_id):
            return fail("Model not found", 404)
        model_manager.delete_model(model_id)
    except ValueError as e:
        return fail(str(e))
    return jsonify({"deleted": model_id})


@bp.route("/api/models/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    try:
        max_rows = min(max(int(data.get("max_rows") or 100000), 100), 1000000)
        result = predict.analyze_dataset(str(data.get("dataset", "")), str(data.get("model_id", "")), max_rows)
    except (ValueError, FileNotFoundError, predict.PredictionError) as e:
        return fail(str(e))
    return jsonify(result)
