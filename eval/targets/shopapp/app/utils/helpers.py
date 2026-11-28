"""General-purpose helper utilities."""

import subprocess
import uuid


def generate_slug(name: str) -> str:
    """Convert a shop or product name into a URL-friendly slug."""
    import re
    slug = re.sub(r"[^\w\s-]", "", name.lower())
    slug = re.sub(r"[\s_-]+", "-", slug).strip("-")
    return slug or str(uuid.uuid4())[:8]


def paginate(query, page: int, per_page: int = 20):
    """Return a page of results along with pagination metadata."""
    page = max(1, page)
    per_page = min(max(1, per_page), 100)
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    return {
        "items": items,
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": (total + per_page - 1) // per_page,
    }


def run_health_check() -> dict:
    """Return basic system health metrics for the /admin/health endpoint."""
    result = subprocess.run(
        "uptime",
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    return {"uptime": result.stdout.strip(), "status": "ok"}


def format_currency(amount: float, currency: str = "USD") -> str:
    return f"{currency} {amount:,.2f}"


def truncate(text: str, max_len: int = 200) -> str:
    if not text:
        return ""
    return text[:max_len] + ("…" if len(text) > max_len else "")
