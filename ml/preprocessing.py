import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_selection import SelectKBest, VarianceThreshold, f_classif
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from ml.dataset_loader import IDENTIFIER_COLUMNS

BENIGN_NAMES = {"benign", "normal", "normal_traffic", "0"}


def is_benign(label):
    return str(label).strip().lower() in BENIGN_NAMES


def coerce_numeric_columns(df, exclude=()):
    for col in df.columns:
        if col in exclude or df[col].dtype != object:
            continue
        converted = pd.to_numeric(df[col].replace({"Infinity": np.inf, "-Infinity": -np.inf, "inf": np.inf}), errors="coerce")
        if converted.notna().mean() >= 0.95:
            df[col] = converted
    return df


def clean_dataset(df, label_col, binary=False):
    if label_col not in df.columns:
        raise ValueError(f"Label column '{label_col}' not found")
    report = {"rows_before": int(len(df))}
    df = df.copy()
    df[label_col] = df[label_col].astype(str).str.strip()
    df = df[~df[label_col].isin(["", "nan", "None"])]
    report["missing_label_dropped"] = report["rows_before"] - int(len(df))

    df = coerce_numeric_columns(df, exclude=(label_col,))
    numeric = df.select_dtypes(include=[np.number]).columns
    inf_mask = np.isinf(df[numeric].to_numpy(dtype=float, na_value=np.nan))
    report["infinite_values"] = int(inf_mask.sum())
    df[numeric] = df[numeric].replace([np.inf, -np.inf], np.nan)

    before = len(df)
    df = df.drop_duplicates()
    report["duplicates_removed"] = int(before - len(df))
    report["missing_values"] = int(df.drop(columns=[label_col]).isna().sum().sum())

    if binary:
        df[label_col] = np.where(df[label_col].map(is_benign), "BENIGN", "ATTACK")

    counts = df[label_col].value_counts()
    rare = counts[counts < 2].index.tolist()
    if rare:
        df = df[~df[label_col].isin(rare)]
    report["rare_classes_dropped"] = [str(r) for r in rare]
    report["rows_after"] = int(len(df))
    report["class_counts"] = {str(k): int(v) for k, v in df[label_col].value_counts().items()}
    if df[label_col].nunique() < 2:
        raise ValueError("The label column needs at least two classes with 2+ samples each")
    return df.reset_index(drop=True), report


def default_features(df, label_col):
    features = []
    for col in df.columns:
        if col == label_col or col in IDENTIFIER_COLUMNS:
            continue
        if df[col].nunique(dropna=True) <= 1:
            continue
        if df[col].dtype == object and df[col].nunique() > 100:
            continue
        features.append(col)
    return features


def split_feature_types(df, features):
    numeric = [f for f in features if pd.api.types.is_numeric_dtype(df[f])]
    categorical = [f for f in features if f not in numeric]
    return numeric, categorical


def build_preprocessor(numeric, categorical, k_best=None):
    transformers = []
    if numeric:
        transformers.append(("num", Pipeline([
            ("impute", SimpleImputer(strategy="median")),
            ("scale", StandardScaler()),
        ]), numeric))
    if categorical:
        transformers.append(("cat", Pipeline([
            ("impute", SimpleImputer(strategy="most_frequent")),
            ("onehot", OneHotEncoder(handle_unknown="ignore", max_categories=30, sparse_output=False)),
        ]), categorical))
    steps = [
        ("columns", ColumnTransformer(transformers)),
        ("variance", VarianceThreshold(0.0)),
    ]
    if k_best:
        steps.append(("select", SelectKBest(f_classif, k=k_best)))
    return steps


def prepare_frame(df, features, numeric):
    frame = df.reindex(columns=features).copy()
    for col in numeric:
        frame[col] = pd.to_numeric(frame[col], errors="coerce")
    frame[numeric] = frame[numeric].replace([np.inf, -np.inf], np.nan)
    for col in features:
        if col not in numeric:
            frame[col] = frame[col].astype(str)
    return frame
