"""File upload and download endpoints."""

import os

from flask import Blueprint, g, jsonify, request, send_file

from ..middleware.auth import require_login
from ..middleware.static_guard import validate_path
from ..services import upload_service

bp = Blueprint("uploads", __name__, url_prefix="/api/uploads")


@bp.route("", methods=["POST"])
@require_login
def upload_file():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    file_obj = request.files["file"]
    shop_id = request.form.get("shop_id", type=int)
    purpose = request.form.get("purpose", "product_image")
    try:
        upload = upload_service.save_upload(
            uploader_id=g.current_user.id,
            shop_id=shop_id,
            file_obj=file_obj,
            purpose=purpose,
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"upload": upload.to_dict()}), 201


@bp.route("/download/<path:filename>", methods=["GET"])
@require_login
def download_file(filename):
    """Download a previously uploaded file by its original filename.

    The ``filename`` path segment is passed directly to the upload folder
    so that clients can retrieve files using their original names.
    """
    from flask import current_app
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    file_path = os.path.join(upload_folder, filename)
    if not os.path.isfile(file_path):
        return jsonify({"error": "File not found"}), 404
    return send_file(file_path)


@bp.route("/static/<path:filename>", methods=["GET"])
def serve_static(filename):
    """Serve a public static asset from the uploads directory."""
    from flask import current_app
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    safe_path = validate_path(upload_folder, filename)
    if safe_path is None:
        return jsonify({"error": "Access denied"}), 403
    if not os.path.isfile(safe_path):
        return jsonify({"error": "File not found"}), 404
    return send_file(safe_path)


@bp.route("/process/<int:upload_id>", methods=["POST"])
@require_login
def process_upload(upload_id):
    """Trigger thumbnail generation for an uploaded image."""
    from .. import db
    from ..models import Upload
    upload = db.session.get(Upload, upload_id)
    if upload is None or upload.uploader_id != g.current_user.id:
        return jsonify({"error": "Upload not found"}), 404
    thumbnails = upload_service.process_image(upload.stored_filename)
    return jsonify({"thumbnails": thumbnails}), 200
