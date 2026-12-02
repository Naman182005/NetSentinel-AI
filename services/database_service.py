import csv
import io
import json
import sqlite3
import threading
import time
from datetime import datetime

import config

db_path = config.DB_PATH
_write_lock = threading.Lock()


def init_db(path=None):
    global db_path
    if path:
        db_path = path
    with open(config.SCHEMA_PATH, "r", encoding="utf-8") as f:
        schema = f.read()
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(schema)
    conn.commit()
    conn.close()


def connect():
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def query(sql, params=()):
    conn = connect()
    try:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def query_one(sql, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql, params=()):
    with _write_lock:
        conn = connect()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def execute_many(sql, rows):
    if not rows:
        return
    with _write_lock:
        conn = connect()
        try:
            conn.executemany(sql, rows)
            conn.commit()
        finally:
            conn.close()


def get_settings():
    settings = dict(config.DEFAULT_SETTINGS)
    for row in query("SELECT key, value FROM settings"):
        if row["key"] in settings:
            try:
                settings[row["key"]] = json.loads(row["value"])
            except ValueError:
                pass
    return settings


def validate_settings(data):
    clean = {}
    errors = {}
    for key, value in data.items():
        if key not in config.SETTING_RULES:
            continue
        kind, low, high = config.SETTING_RULES[key]
        try:
            if kind == "int":
                number = int(float(value))
                if number < low or number > high:
                    raise ValueError(f"must be between {low} and {high}")
                clean[key] = number
            elif kind == "float":
                number = float(value)
                if number < low or number > high:
                    raise ValueError(f"must be between {low} and {high}")
                clean[key] = round(number, 3)
            elif kind == "bool":
                if isinstance(value, str):
                    value = value.lower() in ("1", "true", "yes", "on")
                clean[key] = bool(value)
            elif kind == "choice":
                if value not in low:
                    raise ValueError("invalid option")
                clean[key] = value
            elif kind == "ports":
                clean[key] = normalize_ports(value)
            elif kind == "rules":
                names = value if isinstance(value, (list, tuple)) else str(value).split(",")
                names = [n.strip() for n in names if n.strip()]
                unknown = [n for n in names if n not in config.RULE_NAMES]
                if unknown:
                    raise ValueError(f"unknown rule: {unknown[0]}")
                clean[key] = ",".join(dict.fromkeys(names))
            elif kind == "filter":
                text = str(value).strip()
                if len(text) > 200 or any(ch in text for ch in ";|&`$\n"):
                    raise ValueError("invalid capture filter")
                clean[key] = text
            else:
                text = str(value).strip()
                if len(text) > 100:
                    raise ValueError("too long")
                clean[key] = text
        except (TypeError, ValueError) as e:
            message = str(e)
            if "could not convert" in message or "invalid literal" in message:
                message = "must be a number"
            errors[key] = message
    return clean, errors


def check_severity_bands(clean, errors):
    current = get_settings()
    current.update(clean)
    if not current["sev_medium"] < current["sev_high"] < current["sev_critical"]:
        errors["sev_medium"] = "severity levels must increase: medium < high < critical"
    return errors


def normalize_ports(value):
    if isinstance(value, (list, tuple)):
        parts = value
    else:
        parts = str(value).replace(" ", "").split(",")
    ports = []
    for part in parts:
        if part == "":
            continue
        port = int(part)
        if port < 1 or port > 65535:
            raise ValueError("ports must be between 1 and 65535")
        if port not in ports:
            ports.append(port)
    return ",".join(str(p) for p in ports)


def save_settings(data):
    clean, errors = validate_settings(data)
    if not errors:
        check_severity_bands(clean, errors)
    if errors:
        return None, errors
    for key, value in clean.items():
        execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value)),
        )
    return get_settings(), {}


def reset_settings():
    execute("DELETE FROM settings WHERE key != 'active_model_id'")
    return get_settings()


def time_bounds(params):
    low = None
    high = None
    minutes = params.get("since_minutes")
    if minutes not in (None, ""):
        low = time.time() - float(minutes) * 60
    for key in ("start", "end"):
        text = params.get(key)
        if text:
            try:
                value = datetime.fromisoformat(str(text)).timestamp()
            except ValueError:
                raise ValueError(f"Invalid {key} date")
            if key == "start":
                low = value
            else:
                high = value
    return low, high


def csv_cell(value):
    if isinstance(value, str) and value != "-" and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def csv_stream(columns, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    yield buffer.getvalue()
    for row in rows:
        buffer.seek(0)
        buffer.truncate()
        writer.writerow([csv_cell(row.get(c)) for c in columns])
        yield buffer.getvalue()


def page_numbers(params, default_size=50, max_size=200):
    try:
        page = max(int(params.get("page", 1)), 1)
        size = min(max(int(params.get("per_page", default_size)), 1), max_size)
    except (TypeError, ValueError):
        page, size = 1, default_size
    return page, size
