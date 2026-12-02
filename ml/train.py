import logging
import threading
import time
import uuid
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier

from ml import evaluate, model_manager
from ml.dataset_loader import load_csv, map_to_live_schema, safe_dataset_path
from ml.preprocessing import build_preprocessor, clean_dataset, default_features, prepare_frame, split_feature_types
from services import database_service as db

log = logging.getLogger("netsentinel.train")

GRADIENT_BOOSTING_ROW_CAP = 60000

ALGORITHMS = {
    "random_forest": ("Random Forest", lambda: RandomForestClassifier(n_estimators=100, n_jobs=-1, class_weight="balanced_subsample", random_state=42)),
    "decision_tree": ("Decision Tree", lambda: DecisionTreeClassifier(max_depth=25, class_weight="balanced", random_state=42)),
    "logistic_regression": ("Logistic Regression", lambda: LogisticRegression(max_iter=300, class_weight="balanced")),
    "gradient_boosting": ("Gradient Boosting", lambda: GradientBoostingClassifier(random_state=42)),
}

jobs = {}
_job_lock = threading.Lock()


def stratified_cap(df, label_col, max_rows, seed=42):
    if not max_rows or len(df) <= max_rows:
        return df
    fraction = max_rows / len(df)
    sampled = df.groupby(label_col, group_keys=False).apply(lambda g: g.sample(max(1, int(round(len(g) * fraction))), random_state=seed))
    return sampled.reset_index(drop=True)


def stratified_split(X, y, test_size, seed=42):
    try:
        return train_test_split(X, y, test_size=test_size, stratify=y, random_state=seed), True
    except ValueError:
        return train_test_split(X, y, test_size=test_size, random_state=seed), False


def feature_importances(pipeline, limit=10):
    model = pipeline.named_steps["model"]
    if not hasattr(model, "feature_importances_"):
        return []
    try:
        names = pipeline[:-1].get_feature_names_out()
    except Exception:
        return []
    order = np.argsort(model.feature_importances_)[::-1][:limit]
    return [{"feature": str(names[i]).split("__")[-1], "importance": round(float(model.feature_importances_[i]), 4)} for i in order]


def output_feature_count(pipeline, fallback):
    try:
        return int(len(pipeline[:-1].get_feature_names_out()))
    except Exception:
        return fallback


def train_models(df, label_col, algorithms, dataset_name, data_format="Custom CSV", features=None, binary=False,
                 test_size=0.2, max_rows=None, k_best=None, live_schema=False, progress=None):
    def report(message):
        log.info(message)
        if progress:
            progress(message)

    unknown = [a for a in algorithms if a not in ALGORITHMS]
    if unknown:
        raise ValueError(f"Unknown algorithm: {unknown[0]}")
    if not algorithms:
        raise ValueError("Select at least one algorithm")
    if not 0.05 <= test_size <= 0.5:
        raise ValueError("Test size must be between 0.05 and 0.5")

    if live_schema:
        report("Mapping dataset columns to the live flow schema")
        df = map_to_live_schema(df, label_col, data_format)

    report("Cleaning data: duplicates, missing values, infinite values")
    df, cleaning = clean_dataset(df, label_col, binary=binary)
    df = stratified_cap(df, label_col, max_rows)

    if features:
        missing = [f for f in features if f not in df.columns]
        if missing:
            raise ValueError(f"Selected feature not in dataset: {missing[0]}")
        features = [f for f in features if f != label_col]
    else:
        features = default_features(df, label_col)
    if not features:
        raise ValueError("No usable feature columns were found")

    numeric, categorical = split_feature_types(df, features)
    X = prepare_frame(df, features, numeric)
    encoder = LabelEncoder()
    y = encoder.fit_transform(df[label_col].astype(str))
    classes = [str(c) for c in encoder.classes_]

    report(f"Splitting {len(df):,} rows into train and test sets")
    (X_train, X_test, y_train, y_test), stratified = stratified_split(X, y, test_size)
    synthetic = dataset_name.startswith("SYNTHETIC_")
    trained_at = time.time()
    stamp = datetime.fromtimestamp(trained_at).strftime("%Y%m%d_%H%M%S")
    results = []

    for key in algorithms:
        name, factory = ALGORITHMS[key]
        report(f"Training {name}")
        Xt, yt = X_train, y_train
        capped = False
        if key == "gradient_boosting" and len(Xt) > GRADIENT_BOOSTING_ROW_CAP:
            (Xt, _, yt, _), _ = stratified_split(Xt, yt, 1 - GRADIENT_BOOSTING_ROW_CAP / len(Xt))
            capped = True
        pipeline = Pipeline(build_preprocessor(numeric, categorical, k_best) + [("model", factory())])
        started = time.time()
        pipeline.fit(Xt, yt)
        duration = time.time() - started
        predicted = pipeline.predict(X_test)
        metrics = evaluate.evaluate_predictions(y_test, predicted, classes)
        metrics["training_seconds"] = round(duration, 2)
        metrics["feature_importance"] = feature_importances(pipeline)
        metadata = {
            "algorithm": name,
            "algorithm_key": key,
            "dataset_name": dataset_name,
            "data_format": data_format,
            "synthetic": synthetic,
            "label_column": label_col,
            "binary": binary,
            "live_schema": live_schema,
            "features": features,
            "numeric_features": numeric,
            "categorical_features": categorical,
            "classes": classes,
            "class_counts": cleaning["class_counts"],
            "cleaning": cleaning,
            "train_rows": int(len(Xt)),
            "test_rows": int(len(X_test)),
            "train_rows_capped": capped,
            "stratified_split": stratified,
            "test_size": test_size,
            "feature_count": len(features),
            "model_input_count": output_feature_count(pipeline, len(features)),
            "k_best": k_best,
            "training_seconds": round(duration, 2),
            "trained_at": trained_at,
            "imbalance_note": evaluate.imbalance_note(cleaning["class_counts"]),
        }
        results.append({"model_id": f"{key}_{stamp}", "key": key, "pipeline": pipeline, "metadata": metadata, "metrics": metrics})
        report(f"{name} finished in {duration:.1f}s, macro F1 {metrics['f1_macro']}")
    return results


def public_result(result, saved):
    meta = result["metadata"]
    return {
        "model_id": result["model_id"],
        "algorithm": meta["algorithm"],
        "saved": saved,
        "metrics": result["metrics"],
        "classes": meta["classes"],
        "train_rows": meta["train_rows"],
        "test_rows": meta["test_rows"],
        "feature_count": meta["feature_count"],
        "model_input_count": meta["model_input_count"],
        "train_rows_capped": meta["train_rows_capped"],
        "stratified_split": meta["stratified_split"],
        "synthetic": meta["synthetic"],
        "dataset_name": meta["dataset_name"],
        "imbalance_note": meta["imbalance_note"],
    }


def start_training_job(params):
    with _job_lock:
        if any(j["status"] == "running" for j in jobs.values()):
            raise RuntimeError("A training job is already running")
        job_id = uuid.uuid4().hex[:10]
        jobs[job_id] = {"id": job_id, "status": "running", "messages": [], "results": [], "error": None, "started": time.time(), "pending": {}}
        while len(jobs) > 5:
            jobs.pop(next(iter(jobs)))
    threading.Thread(target=_run_job, args=(job_id, params), daemon=True).start()
    return job_id


def _run_job(job_id, params):
    job = jobs[job_id]
    try:
        path = safe_dataset_path(params["dataset"])
        job["messages"].append("Loading dataset")
        df, info = load_csv(path, max_rows=params.get("load_rows"))
        job["messages"].append(f"Loaded {len(df):,} rows ({info['format']})")
        results = train_models(
            df,
            params["label"],
            params["algorithms"],
            params["dataset"],
            data_format=info["format"],
            features=params.get("features"),
            binary=params.get("binary", False),
            test_size=params.get("test_size", 0.2),
            max_rows=params.get("max_rows"),
            k_best=params.get("k_best"),
            live_schema=params.get("live_schema", False),
            progress=job["messages"].append,
        )
        save = params.get("save", True)
        for result in results:
            if save:
                model_manager.save_model(result["model_id"], result["pipeline"], result["metadata"], result["metrics"])
            else:
                job["pending"][result["model_id"]] = result
            job["results"].append(public_result(result, save))
        db.execute(
            "INSERT INTO analysis_history(ts, kind, dataset_name, model_id, summary) VALUES(?,?,?,?,?)",
            (time.time(), "training", params["dataset"], ",".join(r["model_id"] for r in results), f"Trained {len(results)} model(s) on {results[0]['metadata']['train_rows']:,} rows"),
        )
        job["status"] = "done"
    except Exception as e:
        log.exception("Training job failed")
        job["status"] = "failed"
        job["error"] = str(e) if isinstance(e, (ValueError, FileNotFoundError, KeyError)) else "Training failed. Check logs for details."
    job["finished"] = time.time()


def save_pending(job_id, model_id):
    job = jobs.get(job_id)
    if not job or model_id not in job["pending"]:
        raise KeyError("Nothing to save for this model")
    result = job["pending"].pop(model_id)
    model_manager.save_model(result["model_id"], result["pipeline"], result["metadata"], result["metrics"])
    for item in job["results"]:
        if item["model_id"] == model_id:
            item["saved"] = True


def job_status(job_id):
    job = jobs.get(job_id)
    if not job:
        return None
    return {k: job[k] for k in ("id", "status", "messages", "results", "error", "started")}
