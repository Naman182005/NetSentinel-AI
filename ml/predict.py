import json
import time

import numpy as np
import pandas as pd

from ml import evaluate, model_manager
from ml.dataset_loader import load_csv, map_to_live_schema, normalize_columns, safe_dataset_path
from ml.preprocessing import is_benign, prepare_frame
from services import database_service as db


class PredictionError(ValueError):
    pass


def check_features(metadata, columns):
    missing = [f for f in metadata["features"] if f not in columns]
    if missing:
        shown = ", ".join(missing[:8])
        extra = f" (+{len(missing) - 8} more)" if len(missing) > 8 else ""
        raise PredictionError(f"Dataset is missing {len(missing)} feature(s) required by this model: {shown}{extra}")


def predict_frame(bundle, frame):
    metadata = bundle["metadata"]
    check_features(metadata, frame.columns)
    ready = prepare_frame(frame, metadata["features"], metadata["numeric_features"])
    pipeline = bundle["pipeline"]
    try:
        encoded = pipeline.predict(ready)
        probabilities = pipeline.predict_proba(ready)
    except Exception as e:
        raise PredictionError(f"Prediction failed: {e}") from e
    classes = metadata["classes"]
    labels = [classes[i] for i in encoded]
    confidence = probabilities.max(axis=1)
    return labels, confidence


def predict_flows(bundle, feature_rows):
    if not feature_rows:
        return []
    frame = pd.DataFrame(feature_rows)
    labels, confidence = predict_frame(bundle, frame)
    return [
        {"label": label, "confidence": round(float(conf), 4), "is_attack": not is_benign(label)}
        for label, conf in zip(labels, confidence)
    ]


def analyze_dataset(dataset_name, model_id, max_rows=100000):
    path = safe_dataset_path(dataset_name)
    row = model_manager.get_model(model_id)
    if not row:
        raise PredictionError("Model not found")
    bundle = model_manager.load_model(model_id)
    metadata = bundle["metadata"]
    df, info = load_csv(path, max_rows=max_rows)
    df = normalize_columns(df)
    label_col = metadata["label_column"]
    has_labels = label_col in df.columns
    if metadata.get("live_schema"):
        marker = "__label__"
        source = df.assign(**{marker: df[label_col] if has_labels else "unknown"})
        try:
            frame = map_to_live_schema(source, marker, info["format"])
        except ValueError as e:
            raise PredictionError(str(e)) from e
        true_labels = frame[marker] if has_labels else None
    else:
        frame = df
        true_labels = df[label_col] if has_labels else None

    labels, confidence = predict_frame(bundle, frame)
    counts = pd.Series(labels).value_counts()
    attack_mask = np.array([not is_benign(label) for label in labels])
    result = {
        "dataset_name": dataset_name,
        "model_id": model_id,
        "algorithm": row["algorithm"],
        "model_synthetic": row["synthetic"],
        "dataset_synthetic": dataset_name.startswith("SYNTHETIC_"),
        "format": info["format"],
        "rows_analyzed": int(len(frame)),
        "rows_in_file": int(info["total_rows"]),
        "sampled": bool(info["sampled"]),
        "prediction_counts": {str(k): int(v) for k, v in counts.items()},
        "attack_rows": int(attack_mask.sum()),
        "attack_share": round(float(attack_mask.mean()), 4) if len(attack_mask) else 0.0,
        "mean_confidence": round(float(confidence.mean()), 4) if len(confidence) else 0.0,
        "low_confidence_rows": int((confidence < 0.6).sum()),
        "overlaps_training_data": dataset_name == metadata["dataset_name"],
        "label_comparison": None,
        "preview": [
            {"row": int(i) + 1, "prediction": labels[i], "confidence": round(float(confidence[i]), 4)}
            for i in range(min(25, len(labels)))
        ],
    }
    if has_labels:
        result["label_comparison"] = compare_with_labels(metadata, true_labels, labels)
    db.execute(
        "INSERT INTO analysis_history(ts, kind, dataset_name, model_id, summary) VALUES(?,?,?,?,?)",
        (time.time(), "dataset_analysis", dataset_name, model_id, summary_json(result)),
    )
    return result


def compare_with_labels(metadata, true_labels, predicted):
    classes = metadata["classes"]
    truth = true_labels.astype(str).str.strip()
    if metadata.get("binary"):
        truth = truth.map(lambda v: "BENIGN" if is_benign(v) else "ATTACK")
    index = {name: i for i, name in enumerate(classes)}
    known = truth.isin(index)
    if known.sum() == 0:
        return {"comparable_rows": 0, "note": "None of the dataset labels match the classes this model was trained on."}
    y_true = truth[known].map(index).to_numpy()
    y_pred = np.array([index[p] for p in np.array(predicted)[known.to_numpy()]])
    metrics = evaluate.evaluate_predictions(y_true, y_pred, classes)
    return {
        "comparable_rows": int(known.sum()),
        "skipped_rows": int((~known).sum()),
        "accuracy": metrics["accuracy"],
        "balanced_accuracy": metrics["balanced_accuracy"],
        "f1_macro": metrics["f1_macro"],
        "attack_detection_rate": metrics["attack_detection_rate"],
        "false_positive_rate": metrics["false_positive_rate"],
        "confusion_matrix": metrics["confusion_matrix"],
        "classes": classes,
    }


def summary_json(result):
    keys = ("rows_analyzed", "attack_rows", "attack_share", "prediction_counts", "algorithm", "format", "overlaps_training_data", "model_synthetic", "dataset_synthetic")
    return json.dumps({k: result[k] for k in keys})
