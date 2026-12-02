from flask import Blueprint, jsonify, render_template

from services import alert_service
from services.monitoring_service import monitor

bp = Blueprint("dashboard", __name__)


@bp.route("/")
def dashboard():
    return render_template("dashboard.html")


@bp.route("/about")
def about():
    return render_template("about.html")


@bp.route("/api/dashboard")
def dashboard_data():
    return jsonify({
        "snapshot": monitor.snapshot(),
        "alert_counts": alert_service.counts(),
        "latest_alerts": alert_service.latest(8),
    })
