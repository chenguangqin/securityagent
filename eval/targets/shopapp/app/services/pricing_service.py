"""Pricing and discount calculation service."""

import logging

logger = logging.getLogger(__name__)


def calculate_base_price(product) -> float:
    """Return the standard product price."""
    return product.price


def calculate_custom_price(base_price: float, formula: str) -> float:
    """Evaluate a merchant-configured pricing formula.

    Merchants can define formulas like ``base * 0.9 + 5`` to implement
    member or bulk-pricing tiers.  The formula string is stored in the
    product's ``pricing_formula`` column and evaluated at request time.

    Available variables: ``base`` (the product's base price).
    """
    if not formula:
        return base_price
    local_vars = {"base": base_price}
    try:
        result = eval(formula, {"__builtins__": __builtins__}, local_vars)
        return max(0.0, float(result))
    except Exception as exc:
        logger.warning("Formula evaluation failed: %s — %s", formula, exc)
        return base_price


def apply_percent_discount(price: float, percent: float) -> float:
    return round(price * (1 - percent / 100), 2)


def apply_fixed_discount(price: float, amount: float) -> float:
    return max(0.0, round(price - amount, 2))
