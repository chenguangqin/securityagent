"""File upload processing service."""

import os
import uuid
from werkzeug.utils import secure_filename

from flask import current_app

from .. import db
from ..models import Upload
from ..utils.image_utils import generate_thumbnails
from ..utils.validators import allowed_file_extension


def save_upload(uploader_id: int, shop_id: int, file_obj, purpose: str = "product_image") -> Upload:
    """Persist an uploaded file to disk and record it in the database."""
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    allowed = current_app.config["ALLOWED_EXTENSIONS"]

    original_name = file_obj.filename
    if not allowed_file_extension(original_name, allowed):
        raise ValueError(f"File type not allowed: {original_name}")

    ext = original_name.rsplit(".", 1)[1].lower()
    stored_name = f"{uuid.uuid4().hex}.{ext}"
    dest_path = os.path.join(upload_folder, stored_name)
    os.makedirs(upload_folder, exist_ok=True)
    file_obj.save(dest_path)

    upload = Upload(
        uploader_id=uploader_id,
        shop_id=shop_id,
        original_filename=original_name,
        stored_filename=stored_name,
        file_size=os.path.getsize(dest_path),
        content_type=file_obj.content_type,
        purpose=purpose,
    )
    db.session.add(upload)
    db.session.commit()
    return upload


def process_image(stored_filename: str) -> dict:
    """Generate thumbnails for an uploaded image.

    The *stored_filename* is the UUID-based name under UPLOAD_FOLDER.
    """
    upload_folder = current_app.config["UPLOAD_FOLDER"]
    source_path = os.path.join(upload_folder, stored_filename)
    return generate_thumbnails(source_path)
