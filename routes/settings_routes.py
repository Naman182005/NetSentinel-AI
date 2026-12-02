from flask import Blueprint, jsonify, render_template, request

import config
from routes.common import fail
from services import database_service as db
from services.monitoring_service import monitor

bp = Blueprint("settings", __name__)


@bp.route("/settings")
def settings_page():
    return render_template("settings.html")


@bp.route("/api/settings")
def get_settings():
    return jsonify({"settings": db.get_settings(), "rules": config.SETTING_RULES, "rule_names": config.RULE_NAMES})


@bp.route("/api/settings", methods=["POST"])
def save_settings():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return fail("Settings must be sent as a JSON object")
    settings, errors = db.save_settings(data)
    if errors:
        return jsonify({"error": "Some settings are invalid", "fields": errors}), 400
    monitor.apply_settings(settings)
    return jsonify({"settings": settings})


@bp.route("/api/settings/reset", methods=["POST"])
def reset_settings():
    settings = db.reset_settings()
    monitor.apply_settings(settings)
    return jsonify({"settings": settings})
