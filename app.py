import atexit
import logging
import os
from logging.handlers import RotatingFileHandler

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

import config
from services import database_service as db
from services import traffic_service
from services.monitoring_service import monitor

try:
    from flask_socketio import SocketIO
except ImportError:
    SocketIO = None

socketio = SocketIO(async_mode="threading") if SocketIO else None

NAVIGATION = [
    ("dashboard.dashboard", "Dashboard", "/"),
    ("analysis.traffic_page", "Traffic Explorer", "/traffic"),
    ("monitoring.monitoring_page", "Live Monitoring", "/monitoring"),
    ("alerts.alerts_page", "Alerts Center", "/alerts"),
    ("analysis.ip_page", "IP Intelligence", "/ip-intelligence"),
    ("models.models_page", "ML Models", "/models"),
    ("analysis.history_page", "History", "/history"),
    ("settings.settings_page", "Settings", "/settings"),
    ("dashboard.about", "About", "/about"),
]


def setup_logging():
    os.makedirs(config.LOG_DIR, exist_ok=True)
    root = logging.getLogger()
    if any(isinstance(h, RotatingFileHandler) for h in root.handlers):
        return
    handler = RotatingFileHandler(os.path.join(config.LOG_DIR, "netsentinel.log"), maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


def create_app(db_path=None):
    setup_logging()
    for folder in (config.DATASET_DIR, config.MODEL_DIR, config.LOG_DIR):
        os.makedirs(folder, exist_ok=True)

    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_MB * 1024 * 1024

    db.init_db(db_path)
    traffic_service.mark_interrupted_sessions()

    from routes import alert_routes, analysis_routes, dashboard_routes, model_routes, monitoring_routes, settings_routes

    for module in (dashboard_routes, analysis_routes, monitoring_routes, alert_routes, model_routes, settings_routes):
        app.register_blueprint(module.bp)

    @app.context_processor
    def inject_layout():
        return {
            "navigation": NAVIGATION,
            "realtime_available": socketio is not None,
            "current_endpoint": request.endpoint,
        }

    @app.errorhandler(Exception)
    def handle_error(error):
        if isinstance(error, HTTPException):
            code, message = error.code, error.description
            if code == 413:
                message = f"The file is larger than the {config.MAX_UPLOAD_MB} MB upload limit"
        else:
            logging.getLogger("netsentinel.app").exception("Unhandled error on %s", request.path)
            code, message = 500, "Something went wrong on the server. Details were written to the log file."
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), code
        return render_template("error.html", code=code, message=message), code

    if socketio:
        socketio.init_app(app)
        monitor.set_emitter(lambda event, payload: socketio.emit(event, payload))
    return app


def run():
    app = create_app()
    atexit.register(monitor.shutdown)
    logging.getLogger("netsentinel.app").info("NetSentinel AI starting on %s:%s (realtime=%s)", config.HOST, config.PORT, bool(socketio))
    print(f"NetSentinel AI running at http://{config.HOST}:{config.PORT}")
    if not socketio:
        print("Flask-SocketIO is not installed: the dashboard will use polling instead of push updates.")
    if socketio:
        socketio.run(app, host=config.HOST, port=config.PORT, allow_unsafe_werkzeug=True)
    else:
        app.run(host=config.HOST, port=config.PORT, threaded=True)


if __name__ == "__main__":
    run()
