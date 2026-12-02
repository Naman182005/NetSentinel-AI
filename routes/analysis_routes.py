from flask import Blueprint, jsonify, render_template, request

from routes.common import csv_response, fail
from services import traffic_service
from services.monitoring_service import monitor

bp = Blueprint("analysis", __name__)


@bp.route("/traffic")
def traffic_page():
    return render_template("traffic.html")


@bp.route("/ip-intelligence")
def ip_page():
    return render_template("ip_intelligence.html")


@bp.route("/history")
def history_page():
    return render_template("history.html")


@bp.route("/api/traffic")
def traffic():
    try:
        return jsonify(traffic_service.list_traffic(request.args))
    except ValueError as e:
        return fail(str(e))


@bp.route("/api/traffic/export")
def traffic_export():
    try:
        columns, rows = traffic_service.export_traffic(request.args)
    except ValueError as e:
        return fail(str(e))
    return csv_response("netsentinel_traffic.csv", columns, rows)


@bp.route("/api/traffic/flow/<flow_id>")
def flow(flow_id):
    detail = traffic_service.flow_detail(flow_id)
    if not detail:
        return fail("Flow not found", 404)
    return jsonify(detail)


@bp.route("/api/ip")
def ip_list():
    return jsonify(traffic_service.top_ips())


@bp.route("/api/ip/<path:ip>")
def ip_detail(ip):
    try:
        data = traffic_service.ip_summary(ip)
    except ValueError as e:
        return fail(str(e))
    if not data:
        return fail("No data has been recorded for this address", 404)
    return jsonify(data)


@bp.route("/api/history/sessions")
def sessions():
    try:
        return jsonify(traffic_service.list_sessions(request.args))
    except ValueError as e:
        return fail(str(e))


@bp.route("/api/history/sessions/<int:session_id>")
def session(session_id):
    detail = traffic_service.session_detail(session_id)
    if not detail:
        return fail("Session not found", 404)
    return jsonify(detail)


@bp.route("/api/history/analyses")
def analyses():
    return jsonify(traffic_service.list_analyses(request.args))


@bp.route("/api/history/export/<kind>")
def history_export(kind):
    try:
        columns, rows = traffic_service.export_history(kind)
    except ValueError as e:
        return fail(str(e), 404)
    return csv_response(f"netsentinel_{kind}.csv", columns, rows)


@bp.route("/api/history", methods=["DELETE"])
def clear_history():
    data = request.get_json(silent=True) or {}
    if data.get("confirm") is not True:
        return fail("Confirmation required")
    if monitor.status != "stopped":
        return fail("Stop monitoring before clearing history")
    traffic_service.clear_history()
    monitor.clear()
    return jsonify({"cleared": True})
