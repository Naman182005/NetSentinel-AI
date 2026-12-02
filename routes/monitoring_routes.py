from flask import Blueprint, jsonify, render_template, request

import config
from core.capture_engine import CaptureError, capture_help, scapy_available
from routes.common import fail
from services import database_service as db
from services.monitoring_service import MonitorError, monitor

bp = Blueprint("monitoring", __name__)


@bp.route("/monitoring")
def monitoring_page():
    return render_template("monitoring.html")


@bp.route("/api/monitoring/status")
def status():
    return jsonify(monitor.snapshot())


@bp.route("/api/monitoring/interfaces")
def interfaces():
    info = monitor.interface_info()
    info["scapy"] = scapy_available()
    info["help"] = capture_help()
    return jsonify(info)


@bp.route("/api/monitoring/rules")
def rules():
    settings = db.get_settings()
    disabled = {r for r in settings["disabled_rules"].split(",") if r}
    return jsonify([{"key": k, "name": n, "enabled": k not in disabled} for k, n in config.RULE_NAMES.items()])


@bp.route("/api/monitoring/start", methods=["POST"])
def start():
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", ""))
    interface = str(data.get("interface", ""))[:200]
    try:
        monitor.start(mode, interface)
    except (MonitorError, CaptureError) as e:
        return fail(str(e))
    return jsonify(monitor.snapshot())


@bp.route("/api/monitoring/<action>", methods=["POST"])
def control(action):
    handlers = {"stop": monitor.stop, "pause": monitor.pause, "resume": monitor.resume, "clear": monitor.clear}
    if action not in handlers:
        return fail("Unknown action", 404)
    try:
        handlers[action]()
    except MonitorError as e:
        return fail(str(e))
    return jsonify(monitor.snapshot())


@bp.route("/api/monitoring/flows")
def flows():
    return jsonify(monitor.top_flows())
