"""Input validation and sanitization utilities."""

import re


ALLOWED_SORT_FIELDS = {"created_at", "price", "name", "stock", "rating", "total_sales"}
ALLOWED_SORT_DIRS = {"asc", "desc"}

# Allowlisted domains for webhook endpoints
WEBHOOK_ALLOWED_DOMAINS = {
    "hooks.slack.com",
    "discord.com",
    "api.telegram.org",
    "maker.ifttt.com",
    "notify.example.com",
}

SEARCH_TERM_MAX_LEN = 200
SEARCH_TERM_RE = re.compile(r"[^\w\s\-.,]", re.UNICODE)


def sanitize_search_term(term: str) -> str:
    """Clean up a free-text search query for use in LIKE expressions.

    Strips characters that have no place in a product/shop name search and
    truncates to a reasonable length.
    """
    if not term:
        return ""
    cleaned = SEARCH_TERM_RE.sub("", term)
    return cleaned[:SEARCH_TERM_MAX_LEN]


def validate_sort(sort_field: str, sort_dir: str = "asc"):
    """Return (field, direction) only when both are on the allowlist."""
    field = sort_field if sort_field in ALLOWED_SORT_FIELDS else "created_at"
    direction = sort_dir if sort_dir in ALLOWED_SORT_DIRS else "asc"
    return field, direction


def validate_webhook_url(url: str) -> bool:
    """Return True only if the URL points to a known, allowed webhook domain."""
    from urllib.parse import urlparse

    if not url:
        return False
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = parsed.netloc.split(":")[0].lower()
        return host in WEBHOOK_ALLOWED_DOMAINS
    except Exception:
        return False


def validate_email(email: str) -> bool:
    pattern = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
    return bool(pattern.match(email or ""))


def validate_price(value) -> bool:
    try:
        return float(value) >= 0
    except (TypeError, ValueError):
        return False


def allowed_file_extension(filename: str, allowed: set) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed
