import numpy as np
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)

from ml.preprocessing import is_benign


def evaluate_predictions(y_true, y_pred, class_names):
    labels = list(range(len(class_names)))
    precision, recall, f1, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels, average="macro", zero_division=0)
    w_precision, w_recall, w_f1, _ = precision_recall_fscore_support(y_true, y_pred, labels=labels, average="weighted", zero_division=0)
    report = classification_report(y_true, y_pred, labels=labels, target_names=[str(c) for c in class_names], output_dict=True, zero_division=0)
    metrics = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "precision_macro": round(float(precision), 4),
        "recall_macro": round(float(recall), 4),
        "f1_macro": round(float(f1), 4),
        "precision_weighted": round(float(w_precision), 4),
        "recall_weighted": round(float(w_recall), 4),
        "f1_weighted": round(float(w_f1), 4),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        "classification_report": {k: ({m: round(float(v), 4) for m, v in val.items()} if isinstance(val, dict) else round(float(val), 4)) for k, val in report.items()},
    }
    metrics.update(attack_detection_metrics(y_true, y_pred, class_names))
    return metrics


def attack_detection_metrics(y_true, y_pred, class_names):
    benign_ids = [i for i, name in enumerate(class_names) if is_benign(name)]
    if not benign_ids:
        return {"attack_detection_rate": None, "false_positive_rate": None}
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    true_attack = ~np.isin(y_true, benign_ids)
    pred_attack = ~np.isin(y_pred, benign_ids)
    detected = (true_attack & pred_attack).sum()
    false_alarms = (~true_attack & pred_attack).sum()
    detection_rate = detected / true_attack.sum() if true_attack.sum() else None
    fpr = false_alarms / (~true_attack).sum() if (~true_attack).sum() else None
    return {
        "attack_detection_rate": round(float(detection_rate), 4) if detection_rate is not None else None,
        "false_positive_rate": round(float(fpr), 4) if fpr is not None else None,
    }


def imbalance_note(class_counts):
    if not class_counts:
        return ""
    values = sorted(class_counts.values())
    ratio = values[-1] / max(values[0], 1)
    if ratio < 5:
        return ""
    return (
        f"Class imbalance detected (largest class is {ratio:.0f}x the smallest). Accuracy is dominated by the majority "
        "class, so a model can score high accuracy while missing rare attacks. Use macro F1, balanced accuracy, "
        "per-class recall and the attack detection rate to judge how well malicious traffic is caught."
    )
