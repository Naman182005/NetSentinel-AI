import numpy as np
import pandas as pd
import pytest

from core.feature_extractor import LIVE_FEATURES
from ml import dataset_loader, evaluate, model_manager, predict, train
from ml.preprocessing import clean_dataset


@pytest.fixture(scope="module")
def synthetic():
    return dataset_loader.generate_synthetic_dataset(rows=1500)


def test_synthetic_dataset_is_labelled_and_complete(synthetic):
    assert set(LIVE_FEATURES) <= set(synthetic.columns)
    assert set(synthetic["label"]) == {"BENIGN", "PortScan", "DoS", "BruteForce"}
    assert not synthetic.isna().any().any()


def test_cleaning_handles_duplicates_infinite_and_missing():
    df = pd.DataFrame({
        "a": [1.0, 1.0, np.inf, 4.0, np.nan, 6.0, 7.0, 8.0],
        "b": [1, 1, 2, 3, 4, 5, 6, 7],
        "label": [" BENIGN", " BENIGN", "DoS", "DoS", "BENIGN", "DoS", "BENIGN", "DoS"],
    })
    cleaned, report = clean_dataset(df, "label")
    assert report["duplicates_removed"] == 1
    assert report["infinite_values"] == 1
    assert not np.isinf(cleaned["a"].to_numpy(dtype=float)).any()
    assert set(cleaned["label"]) == {"BENIGN", "DoS"}


def test_cleaning_rejects_missing_label_column():
    with pytest.raises(ValueError):
        clean_dataset(pd.DataFrame({"a": [1, 2]}), "label")


def test_column_names_are_normalised():
    assert dataset_loader.normalize_name(" Flow Duration") == "flow_duration"
    assert dataset_loader.normalize_name("Flow Bytes/s") == "flow_bytes_s"


def test_training_uses_held_out_test_data(synthetic):
    results = train.train_models(synthetic, "label", ["decision_tree", "logistic_regression", "random_forest"], "SYNTHETIC_test.csv")
    assert len(results) == 3
    for result in results:
        meta = result["metadata"]
        assert meta["train_rows"] + meta["test_rows"] == len(synthetic.drop_duplicates())
        assert meta["synthetic"] is True
        assert meta["stratified_split"] is True
        assert 0 <= result["metrics"]["f1_macro"] <= 1
        assert np.array(result["metrics"]["confusion_matrix"]).sum() == meta["test_rows"]


def test_training_rejects_bad_input(synthetic):
    with pytest.raises(ValueError):
        train.train_models(synthetic, "label", ["not_a_model"], "x.csv")
    with pytest.raises(ValueError):
        train.train_models(synthetic, "label", [], "x.csv")
    with pytest.raises(ValueError):
        train.train_models(synthetic, "label", ["decision_tree"], "x.csv", test_size=0.9)


def test_binary_mode_collapses_attack_classes(synthetic):
    result = train.train_models(synthetic, "label", ["decision_tree"], "SYNTHETIC_test.csv", binary=True)[0]
    assert sorted(result["metadata"]["classes"]) == ["ATTACK", "BENIGN"]


def test_model_save_load_and_predict(synthetic, workspace):
    result = train.train_models(synthetic, "label", ["random_forest"], "SYNTHETIC_test.csv", live_schema=True)[0]
    model_manager.save_model(result["model_id"], result["pipeline"], result["metadata"], result["metrics"])
    assert model_manager.get_model(result["model_id"]) is not None
    bundle = model_manager.load_model(result["model_id"])
    rows = synthetic[LIVE_FEATURES].head(5).to_dict("records")
    predictions = predict.predict_flows(bundle, rows)
    assert len(predictions) == 5
    for item in predictions:
        assert item["label"] in result["metadata"]["classes"]
        assert 0 <= item["confidence"] <= 1


def test_prediction_refuses_incompatible_features(synthetic):
    result = train.train_models(synthetic, "label", ["decision_tree"], "SYNTHETIC_test.csv")[0]
    bundle = {"pipeline": result["pipeline"], "metadata": result["metadata"]}
    with pytest.raises(predict.PredictionError):
        predict.predict_frame(bundle, pd.DataFrame({"flow_duration": [1.0]}))


def test_live_compatibility_rules():
    ok, _ = model_manager.live_compatibility({"features": LIVE_FEATURES[:5], "categorical_features": []})
    assert ok
    ok, reason = model_manager.live_compatibility({"features": ["flow_iat_mean"], "categorical_features": []})
    assert not ok and "flow_iat_mean" in reason
    ok, _ = model_manager.live_compatibility({"features": ["protocol"], "categorical_features": ["protocol"]})
    assert not ok


def test_synthetic_model_is_not_used_on_real_traffic(synthetic, workspace):
    result = train.train_models(synthetic, "label", ["decision_tree"], "SYNTHETIC_test.csv", live_schema=True)[0]
    model_manager.save_model(result["model_id"], result["pipeline"], result["metadata"], result["metrics"])
    settings = {"ml_live_enabled": True, "active_model_id": result["model_id"]}
    real, reason = model_manager.active_model_for(settings, simulated=False)
    assert real is None and "synthetic" in reason.lower()
    demo, _ = model_manager.active_model_for(settings, simulated=True)
    assert demo is not None


def test_dataset_path_cannot_escape_dataset_folder(workspace):
    for name in ("../secrets.csv", "..\\secrets.csv", "/etc/passwd", "notes.txt", ""):
        with pytest.raises((ValueError, FileNotFoundError)):
            dataset_loader.safe_dataset_path(name)


def test_imbalance_note_only_when_imbalanced():
    assert evaluate.imbalance_note({"BENIGN": 100, "DoS": 80}) == ""
    assert "accuracy" in evaluate.imbalance_note({"BENIGN": 10000, "DoS": 50}).lower()
