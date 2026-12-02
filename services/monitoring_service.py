import json
import logging
import queue
import threading
import time
from collections import Counter, deque

import config
from core.capture_engine import CaptureEngine, CaptureError, list_interfaces
from core.detection_engine import DetectionEngine
from core.feature_extractor import extract_features
from core.flow_manager import FlowManager
from core.packet_analyzer import WELL_KNOWN_APPS
from core.traffic_simulator import TrafficSimulator
from services import alert_service, traffic_service
from services import database_service as db

log = logging.getLogger("netsentinel.monitor")

FLAG_WINDOW_SECONDS = 300
COUNTER_LIMIT = 5000
TRIM_INTERVAL = 60


class MonitorError(Exception):
    pass


def keep_top(counter, keep=1000):
    if len(counter) > COUNTER_LIMIT:
        for key, _ in counter.most_common()[keep:]:
            del counter[key]


def public_alert(alert):
    keys = ("id", "ts", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "category", "detection_method", "severity", "score", "confidence", "simulated")
    return {k: alert.get(k) for k in keys}


class Monitor:
    def __init__(self):
        self.control = threading.Lock()
        self.lock = threading.RLock()
        self.emitter = None
        self.status = "stopped"
        self.thread = None
        self.capture = None
        self.simulator = None
        self.detector = None
        self.flows = None
        self.queue = queue.Queue(maxsize=config.PACKET_QUEUE_SIZE)
        self.stop_event = threading.Event()
        self.reset_state()

    def reset_state(self):
        self.mode = None
        self.interface = ""
        self.session_id = None
        self.started_at = None
        self.paused_total = 0.0
        self.paused_at = None
        self.ended = None
        self.packets = 0
        self.bytes = 0
        self.threats = 0
        self.critical = 0
        self.suspicious_packets = 0
        self.dropped = 0
        self.protocols = Counter()
        self.sources = Counter()
        self.ports = Counter()
        self.categories = Counter()
        self.severities = Counter()
        self.timeline = deque(maxlen=config.TIMELINE_POINTS)
        self.feed = deque(maxlen=config.LIVE_FEED_SIZE)
        self.recent_alerts = deque(maxlen=20)
        self.flagged = {}
        self.pending_packets = []
        self.pending_flows = []
        self.tick_packets = 0
        self.tick_bytes = 0
        self.tick_threats = 0
        self.last_tick = time.time()
        self.last_trim = time.time()
        self.settings = dict(config.DEFAULT_SETTINGS)

    def set_emitter(self, emitter):
        self.emitter = emitter

    def emit(self, event, payload):
        if self.emitter:
            try:
                self.emitter(event, payload)
            except Exception:
                log.exception("Socket emit failed")

    def interface_info(self):
        try:
            return {"available": True, "interfaces": list_interfaces(), "error": None}
        except CaptureError as e:
            return {"available": False, "interfaces": [], "error": str(e)}

    def start(self, mode, interface=""):
        with self.control:
            if self.status != "stopped":
                raise MonitorError("Monitoring is already active. Stop it first.")
            if mode not in ("live", "demo"):
                raise MonitorError("Mode must be 'live' or 'demo'")
            settings = db.get_settings()
            if mode == "live":
                known = self.interface_info()
                if not known["available"]:
                    raise MonitorError(known["error"])
                names = [i["name"] for i in known["interfaces"]]
                if interface and interface not in names:
                    raise MonitorError("Unknown network interface")
            with self.lock:
                while not self.queue.empty():
                    self.queue.get_nowait()
                self.reset_state()
                self.settings = settings
                self.mode = mode
                self.interface = interface if mode == "live" else "simulated"
                self.detector = DetectionEngine(settings, simulated=(mode == "demo"))
                self.flows = FlowManager(settings["flow_timeout"], settings["active_timeout"], settings["max_flows"])
            if mode == "live":
                self.capture = CaptureEngine(self.on_record)
                try:
                    self.capture.start(interface, settings["capture_filter"])
                except CaptureError:
                    self.capture = None
                    with self.lock:
                        self.reset_state()
                    raise
            with self.lock:
                self.session_id = traffic_service.create_session(mode, self.interface)
                self.started_at = time.time()
                self.last_tick = self.started_at
                self.status = "running"
            self.stop_event.clear()
            self.thread = threading.Thread(target=self.run, daemon=True, name="netsentinel-worker")
            self.thread.start()
            if mode == "demo":
                self.simulator = TrafficSimulator(self.on_record, db.get_settings, lambda: self.status == "paused")
                self.simulator.start()
            log.info("Monitoring started: mode=%s interface=%s session=%s", mode, self.interface, self.session_id)
            self.emit("stats", self.snapshot())

    def pause(self):
        with self.control:
            if self.status != "running":
                raise MonitorError("Monitoring is not running")
            with self.lock:
                self.status = "paused"
                self.paused_at = time.time()
            if self.capture:
                self.capture.paused = True
            self.emit("stats", self.snapshot())

    def resume(self):
        with self.control:
            if self.status != "paused":
                raise MonitorError("Monitoring is not paused")
            with self.lock:
                self.paused_total += time.time() - self.paused_at
                self.paused_at = None
                self.last_tick = time.time()
                self.status = "running"
            if self.capture:
                self.capture.paused = False
            self.emit("stats", self.snapshot())

    def stop(self):
        with self.control:
            if self.status == "stopped":
                return
            if self.capture:
                self.capture.stop()
            if self.simulator:
                self.simulator.stop()
            self.stop_event.set()
            if self.thread:
                self.thread.join(timeout=8)
            with self.lock:
                if self.paused_at:
                    self.paused_total += time.time() - self.paused_at
                    self.paused_at = None
                now = time.time()
                self.ended = now
                while not self.queue.empty():
                    self.handle(self.queue.get_nowait())
                self.finish_flows(self.flows.flush_all(), now)
                for alert in self.detector.evaluate(now, self.prior_alerts):
                    self.raise_alert(alert, now)
                self.flush()
                summary = self.build_summary()
                totals = {"packets": self.packets, "bytes": self.bytes, "flows": self.flows.total_flows, "alerts": self.threats}
                traffic_service.finish_session(self.session_id, totals, summary)
                self.status = "stopped"
                self.capture = None
                self.simulator = None
            log.info("Monitoring stopped: session=%s packets=%s alerts=%s", self.session_id, self.packets, self.threats)
            self.emit("stats", self.snapshot())

    def shutdown(self):
        try:
            self.stop()
        except Exception:
            log.exception("Error while stopping monitor during shutdown")

    def clear(self):
        with self.control:
            if self.status != "stopped":
                raise MonitorError("Stop monitoring before clearing the session")
            with self.lock:
                self.reset_state()
        self.emit("stats", self.snapshot())

    def apply_settings(self, settings):
        with self.lock:
            self.settings = settings
            if self.detector:
                self.detector.apply_settings(settings)
            if self.flows:
                self.flows.flow_timeout = settings["flow_timeout"]
                self.flows.active_timeout = settings["active_timeout"]
                self.flows.max_flows = settings["max_flows"]

    def on_record(self, record):
        if self.status != "running":
            return
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            self.dropped += 1

    def run(self):
        while not self.stop_event.is_set():
            try:
                record = self.queue.get(timeout=0.25)
            except queue.Empty:
                record = None
            try:
                if record is not None:
                    handled = 1
                    self.handle(record)
                    while handled < 3000:
                        try:
                            self.handle(self.queue.get_nowait())
                        except queue.Empty:
                            break
                        handled += 1
                if time.time() - self.last_tick >= 1.0:
                    self.tick()
            except Exception:
                log.exception("Monitor worker error")

    def handle(self, record):
        with self.lock:
            flow, finished = self.flows.update(record)
            self.detector.add_packet(record)
            size = record["size"]
            self.packets += 1
            self.bytes += size
            self.tick_packets += 1
            self.tick_bytes += size
            self.protocols[record["app_protocol"]] += 1
            self.sources[record["src_ip"]] += 1
            if record["dst_port"]:
                self.ports[record["dst_port"]] += 1
            expiry = self.flagged.get(record["src_ip"])
            if expiry and expiry > record["ts"]:
                self.suspicious_packets += 1
            if self.settings["store_packets"]:
                self.pending_packets.append((
                    self.session_id, record["ts"], record["src_ip"], record["dst_ip"], record["src_port"], record["dst_port"],
                    record["protocol"], record["app_protocol"], size, ",".join(record["tcp_flags"]), flow.flow_id, record["source"],
                ))
                if len(self.pending_packets) >= 20000:
                    self.flush()
            self.feed.appendleft({
                "ts": record["ts"], "src_ip": record["src_ip"], "dst_ip": record["dst_ip"], "src_port": record["src_port"],
                "dst_port": record["dst_port"], "protocol": record["app_protocol"], "size": size,
                "flags": ",".join(record["tcp_flags"]), "source": record["source"],
            })
            if finished:
                self.finish_flows(finished, record["ts"])

    def finish_flows(self, flows, now):
        if not flows:
            return
        alerts, flagged = self.detector.classify_flows(flows, now, self.prior_alerts)
        flagged_ids = {item["flow"].flow_id: item for item in flagged}
        for flow in flows:
            hit = flagged_ids.get(flow.flow_id)
            self.pending_flows.append((
                flow.flow_id, self.session_id, flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port, flow.protocol,
                flow.start, flow.last, json.dumps(extract_features(flow)),
                "suspicious" if hit else "normal",
                hit["prediction"]["label"] if hit else None,
                hit["result"]["severity"] if hit else None,
                hit["result"]["score"] if hit else None,
                "ML Detection" if hit else None,
                1 if self.mode == "demo" else 0,
            ))
        if flagged:
            self.flush()
            for item in flagged:
                self.suspicious_packets += item["flow"].packets
                traffic_service.mark_flow(self.session_id, item["flow"].flow_id, item["prediction"]["label"], item["result"]["severity"])
        for alert in alerts:
            self.raise_alert(alert, now)

    def prior_alerts(self, src_ip):
        return alert_service.recent_count(src_ip, time.time() - 600)

    def raise_alert(self, alert, now):
        alert["session_id"] = self.session_id
        alert["id"] = alert_service.insert_alert(alert)
        self.threats += 1
        self.tick_threats += 1
        if alert["severity"] == "CRITICAL":
            self.critical += 1
        self.categories[alert["category"]] += 1
        self.severities[alert["severity"]] += 1
        if alert["detection_method"] == "Rule-Based Detection":
            self.suspicious_packets += alert.get("packets", 0)
        src = alert["src_ip"]
        if traffic_service.is_ip(src):
            self.flagged[src] = now + FLAG_WINDOW_SECONDS
        if len(self.flagged) > COUNTER_LIMIT:
            self.flagged = {k: v for k, v in self.flagged.items() if v > now}
        if alert["detection_method"] == "Rule-Based Detection":
            self.flush()
            traffic_service.mark_packets(
                self.session_id, now - self.detector.rules.window - 2, alert["category"], alert["severity"],
                src_ip=src, dst_ip=alert["dst_ip"],
            )
        public = public_alert(alert)
        self.recent_alerts.appendleft(public)
        self.emit("alert", public)

    def flush(self):
        if self.pending_packets:
            rows, self.pending_packets = self.pending_packets, []
            traffic_service.insert_packets(rows)
        if self.pending_flows:
            rows, self.pending_flows = self.pending_flows, []
            traffic_service.insert_flows(rows)

    def tick(self):
        now = time.time()
        with self.lock:
            elapsed = max(now - self.last_tick, 0.001)
            self.finish_flows(self.flows.expire(now), now)
            for alert in self.detector.evaluate(now, self.prior_alerts):
                self.raise_alert(alert, now)
            self.flush()
            if self.status == "running":
                self.timeline.append({
                    "t": now,
                    "packets": round(self.tick_packets / elapsed, 1),
                    "bytes": round(self.tick_bytes / elapsed, 1),
                    "threats": self.tick_threats,
                })
            self.tick_packets = 0
            self.tick_bytes = 0
            self.tick_threats = 0
            self.last_tick = now
            keep_top(self.sources)
            keep_top(self.ports)
            if now - self.last_trim >= TRIM_INTERVAL:
                self.last_trim = now
                limit = int(self.settings["max_stored_packets"])
                traffic_service.trim("traffic", limit)
                traffic_service.trim("flows", max(limit // 4, 1000))
        self.emit("stats", self.snapshot())

    def duration(self):
        if not self.started_at:
            return 0.0
        end = self.paused_at or self.ended or time.time()
        return max(end - self.started_at - self.paused_total, 0.0)

    def build_summary(self):
        return {
            "mode": self.mode,
            "simulated": self.mode == "demo",
            "duration_seconds": round(self.duration(), 1),
            "protocols": dict(self.protocols.most_common(10)),
            "top_sources": dict(self.sources.most_common(10)),
            "top_ports": {str(p): n for p, n in self.ports.most_common(10)},
            "alert_categories": dict(self.categories),
            "alert_severities": dict(self.severities),
            "suspicious_packets": min(self.suspicious_packets, self.packets),
            "dropped_packets": self.dropped,
            "ml": self.detector.ml_status() if self.detector else None,
        }

    def snapshot(self):
        with self.lock:
            last = self.timeline[-1] if self.timeline else {"packets": 0, "bytes": 0}
            suspicious = min(self.suspicious_packets, self.packets)
            capture = self.capture
            return {
                "status": self.status,
                "mode": self.mode,
                "mode_label": {"live": "Live capture", "demo": "Demo simulation"}.get(self.mode, "Idle"),
                "simulated": self.mode == "demo",
                "interface": self.interface,
                "session_id": self.session_id,
                "started_at": self.started_at,
                "duration": round(self.duration(), 1),
                "packets": self.packets,
                "bytes": self.bytes,
                "flows_total": self.flows.total_flows if self.flows else 0,
                "flows_active": self.flows.active_count() if self.flows else 0,
                "threats": self.threats,
                "critical": self.critical,
                "normal_packets": self.packets - suspicious,
                "suspicious_packets": suspicious,
                "packet_rate": last["packets"],
                "throughput": last["bytes"],
                "protocols": dict(self.protocols.most_common(8)),
                "attack_distribution": dict(self.categories),
                "severity_counts": dict(self.severities),
                "top_sources": [{"ip": ip, "packets": n} for ip, n in self.sources.most_common(8)],
                "top_ports": [
                    {"port": p, "service": WELL_KNOWN_APPS.get(p, ""), "packets": n} for p, n in self.ports.most_common(8)
                ],
                "timeline": [[round(t["t"], 1), t["packets"], t["bytes"], t["threats"]] for t in self.timeline],
                "feed": list(self.feed)[:30],
                "recent_alerts": list(self.recent_alerts)[:10],
                "ml": self.detector.ml_status() if self.detector else None,
                "capture": {
                    "packets_seen": capture.packets_seen if capture else 0,
                    "parse_errors": capture.parse_errors if capture else 0,
                    "dropped": self.dropped,
                    "queue": self.queue.qsize(),
                    "alive": capture.is_alive() if capture else None,
                },
            }

    def top_flows(self):
        with self.lock:
            return self.flows.top_active(15) if self.flows else []


monitor = Monitor()
