#!/usr/bin/env python3
# handler.py
# HubSpot DealPrice AI – Real‑Time Win‑Rate Optimizer

import json
import hashlib
import hmac
import re
import datetime
import decimal
import statistics
import urllib.parse
import math
from typing import Dict, Any, Tuple, Optional

try:
    import httpx  # optional for live API calls
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore


# --------------------------------------------------------------------------- #
# Helper utilities
# --------------------------------------------------------------------------- #

def _mod11_cnpj(cnpj: str) -> bool:
    """
    Validate Brazilian CNPJ using Mod‑11 algorithm.
    """
    cnpj = re.sub(r'\D', '', cnpj)
    if len(cnpj) != 14:
        return False
    weights1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    weights2 = [6] + weights1

    def calc(digits: str, weights: list[int]) -> str:
        s = sum(int(d) * w for d, w in zip(digits, weights))
        r = s % 11
        return '0' if r < 2 else str(11 - r)

    d1 = calc(cnpj[:12], weights1)
    d2 = calc(cnpj[:12] + d1, weights2)
    return cnpj[-2:] == d1 + d2


def _crc16_ccitt(data: bytes) -> int:
    """
    Compute CRC‑16‑CCITT (XModem) checksum.
    """
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = (crc << 1) ^ 0x1021 if (crc & 0x8000) else crc << 1
            crc &= 0xFFFF
    return crc


def _verify_hmac(payload: Dict[str, Any], signature: str, secret: str) -> bool:
    """
    Verify HMAC‑SHA256 signature of the JSON payload.
    """
    payload_copy = {k: v for k, v in payload.items() if k != "hmac_signature"}
    msg = json.dumps(payload_copy, sort_keys=True).encode()
    mac = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, signature)


def _format_decimal(value: decimal.Decimal, places: int = 2) -> str:
    """
    Format a Decimal to a string with the given number of decimal places.
    """
    quant = decimal.Decimal(f"1.{ '0' * places }")
    return f"{value.quantize(quant)}"


# --------------------------------------------------------------------------- #
# Domain logic
# --------------------------------------------------------------------------- #

def calculate_optimal_discount(
    payload: Dict[str, Any],
    tenant_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Compute optimal discount to achieve target margin while staying competitive.
    Returns a detailed breakdown.
    """
    required = {"deal_amount", "competitor_price", "target_margin_percent",
                "deal_stage", "historical_win_rate"}
    if not required.issubset(payload):
        raise ValueError("Missing required fields in payload")

    try:
        deal_amount = decimal.Decimal(str(payload["deal_amount"]))
        competitor_price = decimal.Decimal(str(payload["competitor_price"]))
        target_margin = decimal.Decimal(str(payload["target_margin_percent"])) / 100
        historical_win_rate = decimal.Decimal(str(payload["historical_win_rate"]))
    except (decimal.InvalidOperation, ValueError) as exc:
        raise ValueError("Invalid numeric values") from exc

    if deal_amount <= 0:
        raise ValueError("deal_amount must be positive")

    # Base price to hit target margin
    base_price = deal_amount * (1 - target_margin)

    # Ensure competitiveness
    price = max(base_price, competitor_price)

    # Discount
    discount = deal_amount - price

    # Margin percent relative to deal amount
    margin_percent = (price / deal_amount) * 100

    # Risk scoring: lower win rate increases risk
    risk_score = decimal.Decimal("1.0") - historical_win_rate

    # SLA breach simulation: if deal_stage is proposal_sent and risk high
    sla_breach = risk_score > decimal.Decimal("0.6") and payload["deal_stage"] == "proposal_sent"

    result = {
        "action": "calculate_optimal_discount",
        "deal_amount": _format_decimal(deal_amount),
        "competitor_price": _format_decimal(competitor_price),
        "target_margin_percent": _format_decimal(target_margin * 100),
        "price": _format_decimal(price),
        "discount": _format_decimal(discount),
        "margin_percent": _format_decimal(margin_percent),
        "risk_score": _format_decimal(risk_score),
        "sla_breach": sla_breach,
        "breakdown": {
            "base_price": _format_decimal(base_price),
            "competitor_price": _format_decimal(competitor_price),
            "selected_price": _format_decimal(price),
            "discount": _format_decimal(discount),
            "margin_percent": _format_decimal(margin_percent),
            "risk_score": _format_decimal(risk_score),
            "sla_breach": sla_breach,
        },
    }
    return result


def log_simulation(
    payload: Dict[str, Any],
    tenant_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Log simulation details. In production, this would persist to a DB.
    Here we simply return the payload with a timestamp.
    """
    simulation = {
        "action": "log_simulation",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "payload": payload,
    }
    return simulation


def fetch_market_price(
    payload: Dict[str, Any],
    tenant_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Retrieve market price for a product. If an access token is present,
    perform an authenticated request; otherwise, return a mock price.
    """
    access_token = tenant_ctx.get("access_token")
    product_id = payload.get("product_id", "unknown")
    # Prefer explicit market_price if provided
    if "market_price" in payload:
        try:
            market_price = decimal.Decimal(str(payload["market_price"]))
        except (decimal.InvalidOperation, ValueError):
            market_price = decimal.Decimal("0")
    else:
        competitor_price = payload.get("competitor_price")
        if competitor_price is not None:
            try:
                competitor_price = decimal.Decimal(str(competitor_price))
            except (decimal.InvalidOperation, ValueError):
                competitor_price = decimal.Decimal("0")
            market_price = competitor_price * decimal.Decimal("0.98")
        else:
            market_price = decimal.Decimal("0")

    source = "mock"
    if access_token and httpx:
        url = f"https://api.hubapi.com/marketprice/{urllib.parse.quote(product_id)}"
        headers = {"Authorization": f"Bearer {access_token}"}
        try:
            with httpx.Client(timeout=5) as client:
                resp = client.get(url, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                market_price = decimal.Decimal(str(data.get("price", 0)))
                source = "api"
        except Exception:
            market_price = decimal.Decimal("0")
            source = "api_error"

    result = {
        "action": "fetch_market_price",
        "product_id": product_id,
        "market_price": _format_decimal(market_price),
        "source": source,
    }
    return result


# --------------------------------------------------------------------------- #
# Main entry points
# --------------------------------------------------------------------------- #

def execute_action(
    action: str,
    payload: Dict[str, Any],
    tenant_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Execute a supported action and return a rich result dictionary.
    Unknown actions return a default payload wrapper.
    """
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")

    if action == "calculate_optimal_discount":
        return calculate_optimal_discount(payload, tenant_ctx)
    if action == "log_simulation":
        return log_simulation(payload, tenant_ctx)
    if action == "fetch_market_price":
        return fetch_market_price(payload, tenant_ctx)

    # Default for unknown action
    return {"action": action, "payload": payload}


def handle_webhook(
    event_type: str,
    payload: Dict[str, Any],
    tenant_ctx: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Classify HubSpot webhook events and trigger domain logic.
    """
    if not isinstance(event_type, str):
        raise ValueError("event_type must be a string")

    # Verify HMAC if provided
    signature = payload.get("hmac_signature")
    secret = tenant_ctx.get("hmac_secret")
    if signature and secret:
        if not _verify_hmac(payload, signature, secret):
            return {"handled": False, "event_type": event_type, "error": "invalid_signature"}

    # Map event types to actions
    if event_type == "invoice.payment_failed":
        result = execute_action("log_simulation", payload, tenant_ctx)
    elif event_type == "orders/paid":
        result = execute_action("fetch_market_price", payload, tenant_ctx)
    elif event_type == "order.created":
        result = execute_action("calculate_optimal_discount", payload, tenant_ctx)
    else:
        return {"handled": False, "event_type": event_type}

    return {"handled": True, "event_type": event_type, **result}


# --------------------------------------------------------------------------- #
# Example usage (for local testing only)
# --------------------------------------------------------------------------- #

if __name__ == "__main__":  # pragma: no cover
    sample_payload = {
        "deal_amount": 50000,
        "competitor_price": 47000,
        "target_margin_percent": 20,
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.45,
    }
    tenant = {"access_token": None, "hmac_secret": "supersecret"}
    print(json.dumps(execute_action("calculate_optimal_discount", sample_payload, tenant), indent=2))