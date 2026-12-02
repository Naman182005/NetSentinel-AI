CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT NOT NULL,
    interface TEXT,
    started_at REAL NOT NULL,
    ended_at REAL,
    status TEXT NOT NULL DEFAULT 'running',
    total_packets INTEGER DEFAULT 0,
    total_bytes INTEGER DEFAULT 0,
    total_flows INTEGER DEFAULT 0,
    total_alerts INTEGER DEFAULT 0,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    ts REAL NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    app_protocol TEXT,
    size INTEGER,
    tcp_flags TEXT,
    flow_id TEXT,
    source TEXT,
    category TEXT,
    severity TEXT
);

CREATE INDEX IF NOT EXISTS idx_traffic_session ON traffic(session_id);
CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic(ts);
CREATE INDEX IF NOT EXISTS idx_traffic_src ON traffic(src_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_dst ON traffic(dst_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_flow ON traffic(flow_id);
CREATE INDEX IF NOT EXISTS idx_traffic_session_ts ON traffic(session_id, ts);

CREATE TABLE IF NOT EXISTS flows (
    flow_id TEXT PRIMARY KEY,
    session_id INTEGER,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    start_ts REAL,
    end_ts REAL,
    features TEXT,
    status TEXT,
    category TEXT,
    severity TEXT,
    score INTEGER,
    detection_source TEXT,
    simulated INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_flows_session ON flows(session_id);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    ts REAL NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    category TEXT NOT NULL,
    detection_method TEXT NOT NULL,
    severity TEXT NOT NULL,
    score INTEGER NOT NULL,
    confidence REAL,
    explanation TEXT,
    reasons TEXT,
    recommendation TEXT,
    flow_id TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    acknowledged_at REAL,
    resolved_at REAL,
    simulated INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);
CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip);

CREATE TABLE IF NOT EXISTS models (
    id TEXT PRIMARY KEY,
    algorithm TEXT NOT NULL,
    dataset_name TEXT,
    synthetic INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    metrics TEXT,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS analysis_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    dataset_name TEXT,
    model_id TEXT,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
