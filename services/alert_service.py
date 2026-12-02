import json
import time

from services import database_service as db

COLUMNS = [
    "id", "ts", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "category", "detection_method", "severity",
    "score", "confidence", "explanation", "recommendation", "status", "flow_id", "simulated", "session_id",
]

SORT_COLUMNS = {
    "ts": "ts",
    "score": "score",
    "severity": "CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END",
    "category": "category",
    "src_ip": "src_ip",
    "status": "status",
}

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
STATUSES = ("open", "acknowledged", "resolved")


def insert_alert(alert):
    return db.execute(
        """INSERT INTO alerts(session_id, ts, src_ip, dst_ip, src_port, dst_port, protocol, category, detection_method,
           severity, score, confidence, explanation, reasons, recommendation, flow_id, simulated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            alert.get("session_id"), alert["ts"], alert["src_ip"], alert["dst_ip"], alert["src_port"], alert["dst_port"],
            alert["protocol"], alert["category"], alert["detection_method"], alert["severity"], alert["score"],
            alert.get("confidence"), alert["explanation"], json.dumps(alert["reasons"]), alert["recommendation"],
            alert.get("flow_id"), 1 if alert.get("simulated") else 0,
        ),
    )


def decode(row):
    if row is None:
        return None
    row["simulated"] = bool(row["simulated"])
    if "reasons" in row:
        try:
            row["reasons"] = json.loads(row["reasons"] or "[]")
        except ValueError:
            row["reasons"] = []
    return row


def build_filters(params):
    where = []
    args = []
    text = (params.get("q") or "").strip()
    if text:
        like = f"%{text}%"
        where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR category LIKE ? OR explanation LIKE ? OR CAST(id AS TEXT) = ?)")
        args += [like, like, like, like, text.lstrip("#")]
    severity = (params.get("severity") or "").upper()
    if severity in SEVERITIES:
        where.append("severity = ?")
        args.append(severity)
    status = params.get("status")
    if status in STATUSES:
        where.append("status = ?")
        args.append(status)
    category = params.get("category")
    if category:
        where.append("category = ?")
        args.append(category)
    method = params.get("method")
    if method:
        where.append("detection_method = ?")
        args.append(method)
    ip = (params.get("ip") or "").strip()
    if ip:
        where.append("(src_ip = ? OR dst_ip = ?)")
        args += [ip, ip]
    session = params.get("session_id")
    if session not in (None, ""):
        where.append("session_id = ?")
        args.append(int(session))
    if params.get("simulated") in ("0", "1"):
        where.append("simulated = ?")
        args.append(int(params["simulated"]))
    low, high = db.time_bounds(params)
    if low is not None:
        where.append("ts >= ?")
        args.append(low)
    if high is not None:
        where.append("ts <= ?")
        args.append(high)
    return (" WHERE " + " AND ".join(where)) if where else "", args


def order_clause(params):
    column = SORT_COLUMNS.get(params.get("sort"), SORT_COLUMNS["ts"])
    direction = "ASC" if params.get("order") == "asc" else "DESC"
    return f" ORDER BY {column} {direction}, id DESC"


def list_alerts(params):
    where, args = build_filters(params)
    page, size = db.page_numbers(params)
    total = db.query_one(f"SELECT COUNT(*) AS n FROM alerts{where}", args)["n"]
    rows = db.query(
        f"SELECT {', '.join(COLUMNS)} FROM alerts{where}{order_clause(params)} LIMIT ? OFFSET ?",
        args + [size, (page - 1) * size],
    )
    return {"items": [decode(r) for r in rows], "total": total, "page": page, "per_page": size}


def export_rows(params, limit=100000):
    where, args = build_filters(params)
    rows = db.query(f"SELECT {', '.join(COLUMNS)} FROM alerts{where}{order_clause(params)} LIMIT ?", args + [limit])
    for row in rows:
        row["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["ts"]))
    return COLUMNS, rows


def get_alert(alert_id):
    return decode(db.query_one("SELECT * FROM alerts WHERE id = ?", (alert_id,)))


def set_status(alert_id, status):
    alert = db.query_one("SELECT status FROM alerts WHERE id = ?", (alert_id,))
    if not alert:
        raise KeyError("Alert not found")
    if status == "acknowledged":
        if alert["status"] == "resolved":
            raise ValueError("A resolved alert cannot be acknowledged again")
        db.execute("UPDATE alerts SET status = 'acknowledged', acknowledged_at = ? WHERE id = ?", (time.time(), alert_id))
    elif status == "resolved":
        db.execute(
            "UPDATE alerts SET status = 'resolved', resolved_at = ?, acknowledged_at = COALESCE(acknowledged_at, ?) WHERE id = ?",
            (time.time(), time.time(), alert_id),
        )
    else:
        raise ValueError("Unsupported status")
    return get_alert(alert_id)


def counts():
    rows = db.query("SELECT severity, status, COUNT(*) AS n FROM alerts GROUP BY severity, status")
    result = {"total": 0, "open": 0, "acknowledged": 0, "resolved": 0, "critical_open": 0}
    for row in rows:
        result["total"] += row["n"]
        result[row["status"]] += row["n"]
        if row["severity"] == "CRITICAL" and row["status"] != "resolved":
            result["critical_open"] += row["n"]
    return result


def categories():
    return [r["category"] for r in db.query("SELECT DISTINCT category FROM alerts ORDER BY category")]


def recent_count(src_ip, since_ts):
    row = db.query_one("SELECT COUNT(*) AS n FROM alerts WHERE src_ip = ? AND ts >= ?", (src_ip, since_ts))
    return row["n"] if row else 0


def latest(limit=8):
    rows = db.query(f"SELECT {', '.join(COLUMNS)} FROM alerts ORDER BY ts DESC, id DESC LIMIT ?", (limit,))
    return [decode(r) for r in rows]
