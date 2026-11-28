"""Report generation and retrieval service."""

import os
from datetime import datetime

from flask import current_app

from ..utils.file_utils import read_report_file, write_csv


def list_reports(shop_id: int) -> list:
    """List available reports for a shop."""
    reports_dir = current_app.config.get("REPORTS_FOLDER", "reports")
    shop_dir = os.path.join(reports_dir, str(shop_id))
    if not os.path.isdir(shop_dir):
        return []
    return [
        f for f in os.listdir(shop_dir)
        if f.endswith(".csv") or f.endswith(".json")
    ]


def get_report(shop_id: int, report_name: str) -> str:
    """Return the contents of a report file.

    The report_name is the filename as returned by list_reports().
    """
    reports_dir = current_app.config.get("REPORTS_FOLDER", "reports")
    filepath = os.path.join(reports_dir, str(shop_id), report_name)
    return read_report_file(filepath)


def generate_sales_report(shop_id: int, start_date: str, end_date: str) -> str:
    """Generate a CSV sales report and return the filename."""
    from .. import db
    from ..models import Order, OrderItem

    orders = (
        Order.query
        .filter(
            Order.shop_id == shop_id,
            Order.created_at >= start_date,
            Order.created_at <= end_date,
        )
        .all()
    )
    rows = [
        {
            "order_id": o.id,
            "created_at": o.created_at.isoformat() if o.created_at else "",
            "status": o.status,
            "total_amount": o.total_amount,
            "paid_amount": o.paid_amount,
        }
        for o in orders
    ]
    csv_data = write_csv(rows, ["order_id", "created_at", "status", "total_amount", "paid_amount"])
    return csv_data
