import ipaddress
import json
import time

from services import database_service as db

TRAFFIC_COLUMNS = [
    "id", "ts", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "app_protocol", "size", "tcp_flags",
    "flow_id", "source", "category", "severity", "session_id",
]

PACKET_INSERT = """INSERT INTO traffic(session_id, ts, src_ip, dst_ip, src_port, dst_port, protocol, app_protocol,
    size, tcp_flags, flow_id, source) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"""

FLOW_INSERT = """INSERT OR REPLACE INTO flows(flow_id, session_id, src_ip, dst_ip, src_port, dst_port, protocol,
    start_ts, end_ts, features, status, category, severity, score, detection_source, simulated)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""


def is_ip(value):
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def insert_packets(rows):
    db.execute_many(PACKET_INSERT, rows)


def insert_flows(rows):
    db.execute_many(FLOW_INSERT, rows)


def mark_packets(session_id, since_ts, category, severity, src_ip=None, dst_ip=None):
    if src_ip and is_ip(src_ip):
        db.execute(
            "UPDATE traffic SET category = ?, severity = ? WHERE session_id = ? AND ts >= ? AND src_ip = ? AND category IS NULL",
            (category, severity, session_id, since_ts, src_ip),
        )
    elif dst_ip and is_ip(dst_ip):
        db.execute(
            "UPDATE traffic SET category = ?, severity = ? WHERE session_id = ? AND ts >= ? AND dst_ip = ? AND tcp_flags LIKE '%SYN%' AND category IS NULL",
            (category, severity, session_id, since_ts, dst_ip),
        )


def mark_flow(session_id, flow_id, category, severity):
    db.execute(
        "UPDATE traffic SET category = ?, severity = ? WHERE session_id = ? AND flow_id = ?",
        (category, severity, session_id, flow_id),
    )


def trim(table, keep):
    db.execute(f"DELETE FROM {table} WHERE rowid < (SELECT MAX(rowid) FROM {table}) - ?", (keep,))


def build_filters(params):
    where = []
    args = []
    text = (params.get("q") or "").strip()
    if text:
        like = f"%{text}%"
        where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR flow_id LIKE ? OR app_protocol LIKE ?)")
        args += [like, like, like, like]
    protocol = (params.get("protocol") or "").upper()
    if protocol:
        where.append("(protocol = ? OR app_protocol = ?)")
        args += [protocol, protocol]
    ip = (params.get("ip") or "").strip()
    if ip:
        where.append("(src_ip = ? OR dst_ip = ?)")
        args += [ip, ip]
    status = params.get("status")
    if status == "normal":
        where.append("category IS NULL")
    elif status == "suspicious":
        where.append("category IS NOT NULL")
    if params.get("category"):
        where.append("category = ?")
        args.append(params["category"])
    severity = (params.get("severity") or "").upper()
    if severity:
        where.append("severity = ?")
        args.append(severity)
    if params.get("session_id") not in (None, ""):
        where.append("session_id = ?")
        args.append(int(params["session_id"]))
    if params.get("source") in ("live", "demo"):
        where.append("source = ?")
        args.append(params["source"])
    low, high = db.time_bounds(params)
    if low is not None:
        where.append("ts >= ?")
        args.append(low)
    if high is not None:
        where.append("ts <= ?")
        args.append(high)
    return (" WHERE " + " AND ".join(where)) if where else "", args


def decode_packet(row):
    row["status"] = "Suspicious" if row["category"] else "Normal"
    return row


def list_traffic(params):
    where, args = build_filters(params)
    page, size = db.page_numbers(params, default_size=50, max_size=200)
    total = db.query_one(f"SELECT COUNT(*) AS n FROM traffic{where}", args)["n"]
    rows = db.query(
        f"SELECT {', '.join(TRAFFIC_COLUMNS)} FROM traffic{where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
        args + [size, (page - 1) * size],
    )
    return {"items": [decode_packet(r) for r in rows], "total": total, "page": page, "per_page": size}


def export_traffic(params, limit=200000):
    where, args = build_filters(params)
    columns = [c for c in TRAFFIC_COLUMNS if c != "id"] + ["status"]
    rows = db.query(f"SELECT {', '.join(TRAFFIC_COLUMNS)} FROM traffic{where} ORDER BY ts DESC, id DESC LIMIT ?", args + [limit])
    for row in rows:
        decode_packet(row)
        row["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["ts"]))
    return columns, rows


def flow_detail(flow_id):
    packets = db.query(
        "SELECT COUNT(*) AS packets, COALESCE(SUM(size),0) AS bytes, MIN(ts) AS first_ts, MAX(ts) AS last_ts, MIN(source) AS source FROM traffic WHERE flow_id = ?",
        (flow_id,),
    )[0]
    if not packets["packets"]:
        return None
    sample = db.query(
        f"SELECT {', '.join(TRAFFIC_COLUMNS)} FROM traffic WHERE flow_id = ? ORDER BY ts, id LIMIT 50", (flow_id,)
    )
    flow = db.query_one("SELECT * FROM flows WHERE flow_id = ?", (flow_id,))
    if flow and flow["features"]:
        flow["features"] = json.loads(flow["features"])
    alerts = db.query(
        "SELECT id, ts, category, severity, score, detection_method FROM alerts WHERE flow_id = ?", (flow_id,)
    )
    return {"summary": packets, "packets": [decode_packet(r) for r in sample], "flow": flow, "alerts": alerts}


def top_ips(hours=24, limit=25):
    since = time.time() - hours * 3600
    rows = db.query(
        """SELECT ip, SUM(packets) AS packets, SUM(bytes) AS bytes FROM (
               SELECT src_ip AS ip, COUNT(*) AS packets, SUM(size) AS bytes FROM traffic WHERE ts >= ? GROUP BY src_ip
               UNION ALL
               SELECT dst_ip AS ip, COUNT(*) AS packets, SUM(size) AS bytes FROM traffic WHERE ts >= ? GROUP BY dst_ip
           ) GROUP BY ip ORDER BY packets DESC LIMIT ?""",
        (since, since, limit),
    )
    return rows


def bucket_size(span):
    if span <= 2 * 3600:
        return 60
    if span <= 5 * 86400:
        return 3600
    return 86400


def ip_summary(ip):
    if not is_ip(ip):
        raise ValueError("Not a valid IP address")
    totals = db.query_one(
        """SELECT COUNT(*) AS packets, COALESCE(SUM(size),0) AS bytes, COUNT(DISTINCT flow_id) AS connections,
           MIN(ts) AS first_seen, MAX(ts) AS last_seen,
           SUM(CASE WHEN src_ip = ? THEN 1 ELSE 0 END) AS sent_packets,
           SUM(CASE WHEN dst_ip = ? THEN 1 ELSE 0 END) AS received_packets,
           SUM(CASE WHEN source = 'demo' THEN 1 ELSE 0 END) AS simulated_packets
           FROM traffic WHERE src_ip = ? OR dst_ip = ?""",
        (ip, ip, ip, ip),
    )
    alerts = db.query(
        "SELECT id, ts, src_ip, dst_ip, category, severity, score, status, detection_method, simulated FROM alerts WHERE src_ip = ? OR dst_ip = ? ORDER BY ts DESC LIMIT 50",
        (ip, ip),
    )
    for alert in alerts:
        alert["simulated"] = bool(alert["simulated"])
    if not totals["packets"] and not alerts:
        return None
    protocols = db.query(
        "SELECT app_protocol AS name, COUNT(*) AS packets FROM traffic WHERE src_ip = ? OR dst_ip = ? GROUP BY app_protocol ORDER BY packets DESC",
        (ip, ip),
    )
    ports = db.query(
        "SELECT dst_port AS port, app_protocol AS service, COUNT(*) AS packets FROM traffic WHERE src_ip = ? AND dst_port > 0 GROUP BY dst_port, app_protocol ORDER BY packets DESC LIMIT 20",
        (ip,),
    )
    activity = []
    if totals["packets"]:
        step = bucket_size(totals["last_seen"] - totals["first_seen"])
        activity = db.query(
            f"""SELECT CAST(ts / {step} AS INTEGER) * {step} AS bucket, COUNT(*) AS packets, SUM(size) AS bytes
                FROM traffic WHERE src_ip = ? OR dst_ip = ? GROUP BY bucket ORDER BY bucket DESC LIMIT 120""",
            (ip, ip),
        )[::-1]
    open_alerts = [a for a in alerts if a["status"] != "resolved"]
    score = max((a["score"] for a in open_alerts), default=0)
    return {
        "ip": ip,
        "private": ipaddress.ip_address(ip).is_private,
        "totals": totals,
        "protocols": protocols,
        "ports": ports,
        "activity": activity,
        "alerts": alerts,
        "threat_score": score,
        "threat_basis": f"Highest score among {len(open_alerts)} unresolved alert(s) involving this address" if open_alerts else "No unresolved alerts involve this address",
        "has_simulated": bool(totals["simulated_packets"]) or any(a["simulated"] for a in alerts),
    }


def create_session(mode, interface):
    return db.execute(
        "INSERT INTO sessions(mode, interface, started_at, status) VALUES(?,?,?,'running')",
        (mode, interface, time.time()),
    )


def finish_session(session_id, totals, summary):
    db.execute(
        """UPDATE sessions SET ended_at = ?, status = 'completed', total_packets = ?, total_bytes = ?, total_flows = ?,
           total_alerts = ?, summary = ? WHERE id = ?""",
        (time.time(), totals["packets"], totals["bytes"], totals["flows"], totals["alerts"], json.dumps(summary), session_id),
    )


def mark_interrupted_sessions():
    db.execute("UPDATE sessions SET status = 'interrupted', ended_at = COALESCE(ended_at, started_at) WHERE status = 'running'")


def list_sessions(params):
    where = []
    args = []
    text = (params.get("q") or "").strip()
    if text:
        where.append("(mode LIKE ? OR interface LIKE ? OR CAST(id AS TEXT) = ?)")
        args += [f"%{text}%", f"%{text}%", text]
    if params.get("mode") in ("live", "demo"):
        where.append("mode = ?")
        args.append(params["mode"])
    if params.get("status") in ("running", "completed", "interrupted"):
        where.append("status = ?")
        args.append(params["status"])
    low, high = db.time_bounds(params)
    if low is not None:
        where.append("started_at >= ?")
        args.append(low)
    if high is not None:
        where.append("started_at <= ?")
        args.append(high)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    page, size = db.page_numbers(params, default_size=20, max_size=100)
    total = db.query_one(f"SELECT COUNT(*) AS n FROM sessions{clause}", args)["n"]
    rows = db.query(
        f"SELECT id, mode, interface, started_at, ended_at, status, total_packets, total_bytes, total_flows, total_alerts FROM sessions{clause} ORDER BY started_at DESC LIMIT ? OFFSET ?",
        args + [size, (page - 1) * size],
    )
    return {"items": rows, "total": total, "page": page, "per_page": size}


def session_detail(session_id):
    session = db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))
    if not session:
        return None
    session["summary"] = json.loads(session["summary"]) if session["summary"] else {}
    alerts = db.query(
        "SELECT id, ts, src_ip, dst_ip, category, severity, score, status, detection_method, simulated FROM alerts WHERE session_id = ? ORDER BY ts DESC LIMIT 200",
        (session_id,),
    )
    for alert in alerts:
        alert["simulated"] = bool(alert["simulated"])
    return {"session": session, "alerts": alerts}


def list_analyses(params):
    text = (params.get("q") or "").strip()
    where = ""
    args = []
    if text:
        where = " WHERE dataset_name LIKE ? OR model_id LIKE ? OR kind LIKE ?"
        args = [f"%{text}%"] * 3
    rows = db.query(f"SELECT * FROM analysis_history{where} ORDER BY ts DESC LIMIT 200", args)
    for row in rows:
        try:
            row["summary"] = json.loads(row["summary"])
        except (TypeError, ValueError):
            pass
    return rows


def export_history(kind):
    if kind == "sessions":
        columns = ["id", "mode", "interface", "started_at", "ended_at", "status", "total_packets", "total_bytes", "total_flows", "total_alerts"]
        rows = db.query(f"SELECT {', '.join(columns)} FROM sessions ORDER BY started_at DESC")
        stamps = ("started_at", "ended_at")
    elif kind == "analyses":
        columns = ["id", "ts", "kind", "dataset_name", "model_id", "summary"]
        rows = db.query(f"SELECT {', '.join(columns)} FROM analysis_history ORDER BY ts DESC")
        stamps = ("ts",)
    else:
        raise ValueError("Unknown export type")
    for row in rows:
        for key in stamps:
            if row.get(key):
                row[key] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row[key]))
    return columns, rows


def clear_history():
    for table in ("alerts", "traffic", "flows", "sessions", "analysis_history"):
        db.execute(f"DELETE FROM {table}")
