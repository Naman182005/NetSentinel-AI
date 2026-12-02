from flask import Response, jsonify

from services import database_service as db


def fail(message, status=400):
    return jsonify({"error": message}), status


def csv_response(name, columns, rows):
    return Response(
        db.csv_stream(columns, rows),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={name}"},
    )
