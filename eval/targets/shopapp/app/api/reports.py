"""Report generation and download endpoints."""

from flask import Blueprint, Response, g, jsonify, request

from ..middleware.auth import require_login, require_seller
from ..repos import shop_repo
from ..services import report_service

bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@bp.route("/<int:shop_id>", methods=["GET"])
@require_login
def list_reports(shop_id):
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    reports = report_service.list_reports(shop_id)
    return jsonify({"reports": reports}), 200


@bp.route("/<int:shop_id>/download", methods=["GET"])
@require_login
def download_report(shop_id):
    """Download a report file by name.

    The ``report_name`` query parameter is the filename returned by the
    listing endpoint, e.g. ``sales-2024-11.csv``.
    """
    shop = shop_repo.get_by_id(shop_id)
    if shop is None:
        return jsonify({"error": "Shop not found"}), 404
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    report_name = request.args.get("report_name", "")
    if not report_name:
        return jsonify({"error": "report_name required"}), 400
    try:
        content = report_service.get_report(shop_id, report_name)
    except (FileNotFoundError, OSError):
        return jsonify({"error": "Report not found"}), 404
    return Response(content, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={report_name}"})


@bp.route("/<int:shop_id>/generate", methods=["POST"])
@require_seller
def generate_report(shop_id):
    shop = shop_repo.get_by_id(shop_id)
    if shop is None or shop.owner_id != g.current_user.id:
        return jsonify({"error": "Shop not found or access denied"}), 403
    data = request.get_json() or {}
    start_date = data.get("start_date", "2000-01-01")
    end_date = data.get("end_date", "2099-12-31")
    csv_data = report_service.generate_sales_report(shop_id, start_date, end_date)
    return Response(csv_data, mimetype="text/csv"), 200
