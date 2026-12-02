import os
import random
import re

import numpy as np
import pandas as pd

import config
from core.feature_extractor import LIVE_FEATURES

NSL_KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
    "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login",
    "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]

LABEL_CANDIDATES = ["label", "class", "attack_cat", "attack", "target", "category", "y"]

IDENTIFIER_COLUMNS = {
    "flow_id", "src_ip", "dst_ip", "source_ip", "destination_ip", "timestamp", "ts", "id", "unnamed_0",
    "simillarhttp", "difficulty", "attack_cat_raw",
}

CICIDS_TO_LIVE = {
    "destination_port": "dst_port",
    "dst_port": "dst_port",
    "source_port": "src_port",
    "src_port": "src_port",
    "total_fwd_packets": "fwd_packets",
    "tot_fwd_pkts": "fwd_packets",
    "total_backward_packets": "bwd_packets",
    "tot_bwd_pkts": "bwd_packets",
    "min_packet_length": "min_packet_size",
    "pkt_len_min": "min_packet_size",
    "max_packet_length": "max_packet_size",
    "pkt_len_max": "max_packet_size",
    "packet_length_mean": "avg_packet_size",
    "pkt_len_mean": "avg_packet_size",
    "packet_length_std": "packet_size_std",
    "pkt_len_std": "packet_size_std",
    "flow_packets_s": "packet_rate",
    "flow_pkts_s": "packet_rate",
    "flow_bytes_s": "bytes_per_sec",
    "flow_byts_s": "bytes_per_sec",
    "syn_flag_count": "syn_count",
    "syn_flag_cnt": "syn_count",
    "ack_flag_count": "ack_count",
    "ack_flag_cnt": "ack_count",
    "fin_flag_count": "fin_count",
    "fin_flag_cnt": "fin_count",
    "rst_flag_count": "rst_count",
    "rst_flag_cnt": "rst_count",
    "protocol": "protocol",
}


def normalize_name(name):
    text = re.sub(r"[^0-9a-zA-Z]+", "_", str(name).strip().lower())
    return text.strip("_") or "column"


def normalize_columns(df):
    names = []
    seen = {}
    for col in df.columns:
        name = normalize_name(col)
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 0
        names.append(name)
    df.columns = names
    return df


def safe_dataset_path(name):
    base = os.path.basename(str(name or ""))
    if not base or base.startswith(".") or not base.lower().endswith(".csv"):
        raise ValueError("Invalid dataset name")
    path = os.path.realpath(os.path.join(config.DATASET_DIR, base))
    if os.path.dirname(path) != os.path.realpath(config.DATASET_DIR):
        raise ValueError("Invalid dataset path")
    if not os.path.isfile(path):
        raise FileNotFoundError("Dataset not found")
    return path


def list_datasets():
    items = []
    for name in sorted(os.listdir(config.DATASET_DIR)):
        path = os.path.join(config.DATASET_DIR, name)
        if name.lower().endswith(".csv") and os.path.isfile(path):
            items.append({
                "name": name,
                "size_mb": round(os.path.getsize(path) / 1048576, 2),
                "synthetic": name.startswith("SYNTHETIC_"),
            })
    return items


def count_rows(path):
    with open(path, "rb") as f:
        return max(sum(1 for _ in f) - 1, 0)


def looks_like_nsl_kdd(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        first = f.readline().strip().split(",")
    if len(first) not in (42, 43):
        return False
    return first[1].strip().lower() in ("tcp", "udp", "icmp")


def load_csv(path, max_rows=None, seed=42):
    nsl = looks_like_nsl_kdd(path)
    header = None if nsl else "infer"
    skip = None
    total = count_rows(path) + (1 if nsl else 0)
    if max_rows and total > max_rows:
        keep_ratio = max_rows / total
        rng = random.Random(seed)
        first_data_row = 0 if nsl else 1
        skip = lambda i: i >= first_data_row and rng.random() > keep_ratio
    df = pd.read_csv(path, header=header, skiprows=skip, low_memory=False, encoding_errors="ignore")
    if nsl:
        df.columns = NSL_KDD_COLUMNS[: len(df.columns)]
    df = normalize_columns(df)
    for col in df.select_dtypes(include=["float64"]).columns:
        df[col] = pd.to_numeric(df[col], downcast="float")
    fmt = "NSL-KDD" if nsl else detect_format(df)
    return df, {"format": fmt, "total_rows": total, "sampled": bool(skip)}


def detect_format(df):
    cols = set(df.columns)
    if {"flow_duration", "flow_bytes_s", "label"} <= cols and "fwd_packet_length_max" in cols:
        return "CICIDS2017"
    if set(LIVE_FEATURES) <= cols:
        return "NetSentinel flow schema"
    if {"protocol_type", "service", "flag", "src_bytes"} <= cols:
        return "NSL-KDD"
    return "Custom CSV"


def guess_label_column(df):
    for name in LABEL_CANDIDATES:
        if name in df.columns:
            return name
    return df.columns[-1]


def profile(df, info, preview_rows=15):
    preview = df.head(preview_rows).replace([np.inf, -np.inf], np.nan)
    preview = preview.astype(object).where(pd.notnull(preview), None)
    label = guess_label_column(df)
    columns = []
    for col in df.columns:
        columns.append({
            "name": col,
            "dtype": str(df[col].dtype),
            "missing": int(df[col].isna().sum()),
            "unique": int(df[col].nunique(dropna=True)),
            "identifier": col in IDENTIFIER_COLUMNS,
        })
    label_counts = {}
    if label in df.columns and df[label].nunique() <= 100:
        label_counts = {str(k): int(v) for k, v in df[label].value_counts().head(30).items()}
    return {
        "format": info["format"],
        "rows": int(len(df)),
        "total_rows": int(info["total_rows"]),
        "sampled": info["sampled"],
        "columns": columns,
        "column_count": len(df.columns),
        "label_guess": label,
        "label_counts": label_counts,
        "live_mappable": live_mappable_columns(df.columns),
        "preview_columns": list(preview.columns),
        "preview": preview.values.tolist(),
    }


def live_mappable_columns(columns):
    mapped = set()
    cols = set(columns)
    for source, target in CICIDS_TO_LIVE.items():
        if source in cols:
            mapped.add(target)
    if "flow_duration" in cols:
        mapped.add("flow_duration")
    if {"total_fwd_packets", "total_backward_packets"} <= cols or {"tot_fwd_pkts", "tot_bwd_pkts"} <= cols:
        mapped.add("total_packets")
    if {"total_length_of_fwd_packets", "total_length_of_bwd_packets"} <= cols or {"totlen_fwd_pkts", "totlen_bwd_pkts"} <= cols:
        mapped.add("total_bytes")
    for feat in LIVE_FEATURES:
        if feat in cols:
            mapped.add(feat)
    return sorted(mapped, key=LIVE_FEATURES.index)


def map_to_live_schema(df, label_col, fmt):
    out = pd.DataFrame(index=df.index)
    cols = set(df.columns)
    if fmt == "NetSentinel flow schema":
        for feat in LIVE_FEATURES:
            if feat in cols:
                out[feat] = df[feat]
    else:
        for source, target in CICIDS_TO_LIVE.items():
            if source in cols and target not in out.columns:
                out[target] = pd.to_numeric(df[source], errors="coerce")
        if "flow_duration" in cols:
            out["flow_duration"] = pd.to_numeric(df["flow_duration"], errors="coerce") / 1_000_000
        for fwd, bwd, target in (
            ("total_fwd_packets", "total_backward_packets", "total_packets"),
            ("tot_fwd_pkts", "tot_bwd_pkts", "total_packets"),
            ("total_length_of_fwd_packets", "total_length_of_bwd_packets", "total_bytes"),
            ("totlen_fwd_pkts", "totlen_bwd_pkts", "total_bytes"),
        ):
            if fwd in cols and bwd in cols and target not in out.columns:
                out[target] = pd.to_numeric(df[fwd], errors="coerce") + pd.to_numeric(df[bwd], errors="coerce")
    if out.empty:
        raise ValueError("None of the dataset columns can be mapped to the live flow schema")
    out = out[[f for f in LIVE_FEATURES if f in out.columns]]
    out[label_col] = df[label_col].values
    return out


def generate_synthetic_dataset(rows=6000, seed=7):
    rng = np.random.default_rng(seed)
    parts = []

    def block(n, label, duration, packets, size, syn_ratio, ack_ratio, dst_ports, protocol, src_port_range=(1024, 65535), fwd_share=0.55):
        duration_v = np.abs(rng.normal(duration[0], duration[1], n)) + 0.001
        packets_v = np.maximum(1, rng.poisson(packets, n))
        sizes = np.abs(rng.normal(size[0], size[1], n)) + 40
        total_bytes = packets_v * sizes
        fwd = np.maximum(1, np.round(packets_v * np.clip(rng.normal(fwd_share, 0.1, n), 0.05, 1.0))).astype(int)
        fwd = np.minimum(fwd, packets_v)
        syn = np.round(packets_v * syn_ratio * rng.uniform(0.7, 1.3, n)).astype(int)
        ack = np.round(packets_v * ack_ratio * rng.uniform(0.7, 1.3, n)).astype(int)
        return pd.DataFrame({
            "flow_duration": duration_v.round(6),
            "total_packets": packets_v,
            "total_bytes": total_bytes.round(0),
            "fwd_packets": fwd,
            "bwd_packets": packets_v - fwd,
            "avg_packet_size": sizes.round(3),
            "min_packet_size": np.maximum(40, sizes - rng.uniform(0, size[1] + 1, n)).round(0),
            "max_packet_size": (sizes + rng.uniform(0, size[1] + 1, n)).round(0),
            "packet_size_std": np.abs(rng.normal(size[1], size[1] / 3 + 1, n)).round(3),
            "packet_rate": (packets_v / duration_v).round(3),
            "bytes_per_sec": (total_bytes / duration_v).round(3),
            "syn_count": syn,
            "ack_count": ack,
            "fin_count": rng.binomial(2, 0.4 if protocol == 6 and label == "BENIGN" else 0.05, n),
            "rst_count": rng.binomial(2, 0.6 if label == "PortScan" else 0.05, n),
            "src_port": rng.integers(src_port_range[0], src_port_range[1], n),
            "dst_port": rng.choice(dst_ports, n),
            "protocol": protocol,
            "label": label,
        })

    n_benign = int(rows * 0.7)
    n_attack = (rows - n_benign) // 3
    parts.append(block(n_benign // 2, "BENIGN", (8, 6), 40, (700, 400), 0.03, 0.9, [443, 80, 8080, 22], 6))
    parts.append(block(n_benign - n_benign // 2, "BENIGN", (0.3, 0.2), 2, (120, 60), 0.0, 0.0, [53, 123, 443], 17))
    parts.append(block(n_attack, "PortScan", (0.01, 0.01), 1, (60, 5), 1.0, 0.0, list(range(1, 1024)), 6, fwd_share=0.9))
    parts.append(block(n_attack, "DoS", (3, 2), 600, (80, 30), 0.9, 0.05, [80, 443], 6, fwd_share=0.97))
    parts.append(block(rows - n_benign - 2 * n_attack, "BruteForce", (2, 1), 18, (150, 50), 0.08, 0.8, [22, 21, 3389], 6))
    df = pd.concat(parts, ignore_index=True)
    noise_idx = rng.choice(len(df), size=int(len(df) * 0.03), replace=False)
    df.loc[noise_idx, "packet_rate"] = df.loc[noise_idx, "packet_rate"] * rng.uniform(0.2, 5, len(noise_idx))
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


def save_synthetic_dataset(rows=6000):
    df = generate_synthetic_dataset(rows)
    name = "SYNTHETIC_demo_flows.csv"
    df.to_csv(os.path.join(config.DATASET_DIR, name), index=False)
    return name
