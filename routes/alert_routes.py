from flask import Blueprint, jsonify, render_template, request

from routes.common import csv_response, fail
from services import alert_service

bp = Blueprint("alerts", __name__)


@bp.route("/alerts")
def alerts_page():
    return render_template("alerts.html")


@bp.route("/api/alerts")
def list_alerts():
    try:
        return jsonify(alert_service.list_alerts(request.args))
    except ValueError as e:
        return fail(str(e))


@bp.route("/api/alerts/meta")
def meta():
    return jsonify({"categories": alert_service.categories(), "counts": alert_service.counts()})


@bp.route("/api/alerts/export")
def export():
    try:
        columns, rows = alert_service.export_rows(request.args)
    except ValueError as e:
        return fail(str(e))
    return csv_response("netsentinel_alerts.csv", columns, rows)


@bp.route("/api/alerts/<int:alert_id>")
def detail(alert_id):
    alert = alert_service.get_alert(alert_id)
    if not alert:
        return fail("Alert not found", 404)
    return jsonify(alert)


@bp.route("/api/alerts/<int:alert_id>/<action>", methods=["POST"])
def change_status(alert_id, action):
    status = {"acknowledge": "acknowledged", "resolve": "resolved"}.get(action)
    if not status:
        return fail("Unknown action", 404)
    try:
        return jsonify(alert_service.set_status(alert_id, status))
    except KeyError:
        return fail("Alert not found", 404)
    except ValueError as e:
        return fail(str(e))
