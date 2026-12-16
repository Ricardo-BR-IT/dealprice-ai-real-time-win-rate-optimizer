import json
import hmac
import hashlib
import datetime
import decimal
import pytest

from handler import execute_action, handle_webhook, _format_decimal, _verify_hmac


# --------------------------------------------------------------------------- #
# Helper to compute HMAC signature for test payloads
# --------------------------------------------------------------------------- #
def make_signature(payload: dict, secret: str) -> str:
    payload_copy = {k: v for k, v in payload.items() if k != "hmac_signature"}
    msg = json.dumps(payload_copy, sort_keys=True).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- #
# Test 1 – Default sample payload for calculate_optimal_discount
# --------------------------------------------------------------------------- #
def test_default_calculate_optimal_discount():
    payload = {
        "deal_amount": 50000,
        "competitor_price": 47000,
        "target_margin_percent": 20,
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.45,
    }
    tenant = {"access_token": None, "hmac_secret": "supersecret"}
    result = execute_action("calculate_optimal_discount", payload, tenant)

    assert result["action"] == "calculate_optimal_discount"
    assert result["deal_amount"] == "50000.00"
    assert result["competitor_price"] == "47000.00"
    assert result["target_margin_percent"] == "20.00"
    assert result["price"] == "47000.00"
    assert result["discount"] == "3000.00"
    assert result["margin_percent"] == "94.00"
    assert result["risk_score"] == "0.55"
    assert result["sla_breach"] is False

    # breakdown consistency
    bd = result["breakdown"]
    assert bd["base_price"] == "40000.00"
    assert bd["selected_price"] == "47000.00"
    assert bd["sla_breach"] is False


# --------------------------------------------------------------------------- #
# Test 2 – Secondary actions with edge‑case values
# --------------------------------------------------------------------------- #
def test_calculate_optimal_discount_edge_cases():
    # Missing required field
    payload_missing = {
        "deal_amount": 1000,
        "competitor_price": 800,
        "target_margin_percent": 10,
        # "deal_stage" missing
        "historical_win_rate": 0.5,
    }
    with pytest.raises(ValueError):
        execute_action("calculate_optimal_discount", payload_missing, {})

    # Negative deal_amount
    payload_negative = {
        "deal_amount": -1000,
        "competitor_price": 800,
        "target_margin_percent": 10,
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.5,
    }
    with pytest.raises(ValueError):
        execute_action("calculate_optimal_discount", payload_negative, {})

    # Extremely high target margin
    payload_high_margin = {
        "deal_amount": 1000,
        "competitor_price": 800,
        "target_margin_percent": 150,  # 150%
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.5,
    }
    result = execute_action("calculate_optimal_discount", payload_high_margin, {})
    # Base price becomes negative, but price is max(base, competitor)
    assert result["price"] == "800.00"
    assert result["discount"] == "200.00"
    assert result["margin_percent"] == "80.00"


def test_log_simulation_returns_timestamp_and_payload():
    payload = {"foo": "bar"}
    tenant = {}
    result = execute_action("log_simulation", payload, tenant)
    assert result["action"] == "log_simulation"
    # timestamp should be ISO format
    datetime.datetime.fromisoformat(result["timestamp"])
    assert result["payload"] == payload


def test_fetch_market_price_with_and_without_market_price(monkeypatch):
    # Case 1: market_price provided explicitly
    payload = {"market_price": 1234.56, "product_id": "abc"}
    tenant = {}
    result = execute_action("fetch_market_price", payload, tenant)
    assert result["market_price"] == "1234.56"
    assert result["source"] == "mock"

    # Case 2: no market_price, but competitor_price present
    payload = {"competitor_price": 2000, "product_id": "xyz"}
    result = execute_action("fetch_market_price", payload, tenant)
    assert result["market_price"] == "1960.00"  # 2000 * 0.98
    assert result["source"] == "mock"

    # Case 3: no market_price, no competitor_price
    payload = {"product_id": "nope"}
    result = execute_action("fetch_market_price", payload, tenant)
    assert result["market_price"] == "0.00"
    assert result["source"] == "mock"

    # Case 4: access_token present but httpx is None (simulate)
    monkeypatch.setattr("handler.httpx", None)
    tenant = {"access_token": "dummy"}
    result = execute_action("fetch_market_price", {"product_id": "id"}, tenant)
    assert result["source"] == "mock"


# --------------------------------------------------------------------------- #
# Test 3 – handle_webhook with realistic payloads
# --------------------------------------------------------------------------- #
def test_handle_webhook_invoice_payment_failed():
    payload = {"invoice_id": "inv123", "amount": 100}
    tenant = {"hmac_secret": "secret"}
    signature = make_signature(payload, tenant["hmac_secret"])
    payload["hmac_signature"] = signature

    result = handle_webhook("invoice.payment_failed", payload, tenant)
    assert result["handled"] is True
    assert result["event_type"] == "invoice.payment_failed"
    assert result["action"] == "log_simulation"
    assert result["timestamp"]  # present
    assert result["payload"] == payload


def test_handle_webhook_order_created_and_paid():
    # order.created triggers calculate_optimal_discount
    payload = {
        "deal_amount": 20000,
        "competitor_price": 19000,
        "target_margin_percent": 15,
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.6,
    }
    tenant = {"hmac_secret": "secret"}
    signature = make_signature(payload, tenant["hmac_secret"])
    payload["hmac_signature"] = signature

    result = handle_webhook("order.created", payload, tenant)
    assert result["handled"] is True
    assert result["action"] == "calculate_optimal_discount"
    assert result["price"] == "19000.00"

    # orders/paid triggers fetch_market_price
    payload_paid = {"product_id": "prod123", "competitor_price": 500}
    signature_paid = make_signature(payload_paid, tenant["hmac_secret"])
    payload_paid["hmac_signature"] = signature_paid
    result_paid = handle_webhook("orders/paid", payload_paid, tenant)
    assert result_paid["handled"] is True
    assert result_paid["action"] == "fetch_market_price"
    assert result_paid["market_price"] == "490.00"


def test_handle_webhook_unknown_event():
    payload = {"foo": "bar"}
    tenant = {}
    result = handle_webhook("unknown.event", payload, tenant)
    assert result["handled"] is False
    assert result["event_type"] == "unknown.event"


# --------------------------------------------------------------------------- #
# Test 4 – Boundary / invalid value resilience
# --------------------------------------------------------------------------- #
def test_execute_action_invalid_payload_type():
    with pytest.raises(ValueError):
        execute_action("log_simulation", ["not", "a", "dict"], {})


def test_handle_webhook_invalid_event_type():
    payload = {}
    tenant = {}
    with pytest.raises(ValueError):
        handle_webhook(123, payload, tenant)


def test_handle_webhook_invalid_signature():
    payload = {"foo": "bar"}
    tenant = {"hmac_secret": "secret"}
    payload["hmac_signature"] = "invalidsignature"
    result = handle_webhook("order.created", payload, tenant)
    assert result["handled"] is False
    assert result["error"] == "invalid_signature"


def test_calculate_optimal_discount_invalid_numeric():
    payload = {
        "deal_amount": "not_a_number",
        "competitor_price": 47000,
        "target_margin_percent": 20,
        "deal_stage": "proposal_sent",
        "historical_win_rate": 0.45,
    }
    with pytest.raises(ValueError):
        execute_action("calculate_optimal_discount", payload, {})


def test_fetch_market_price_missing_product_id():
    payload = {"competitor_price": 1000}
    tenant = {}
    result = execute_action("fetch_market_price", payload, tenant)
    assert result["product_id"] == "unknown"
    assert result["market_price"] == "980.00"  # 1000 * 0.98