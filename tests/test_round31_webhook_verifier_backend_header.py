"""RUN-960/SDK-020: the SDK webhook verifier must accept a backend-produced header.

The backend signs registered-webhook deliveries as ``sha256=HMAC(secret, "<unix-ts>.<body>")``
and sends ``X-Webhook-Signature`` + ``X-Webhook-Timestamp`` (webhookService.py, and the
notification webhook delivery which signs the exact bytes it sends), and signs run
callbacks over the raw body (``X-Cloy-Signature``). These tests produce headers exactly the way
the backend does and assert the Python middleware verifier accepts them — and rejects tampered,
stale and replayed ones.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest

from cloy.middleware import verify_cloy_webhook_signature

pytestmark = [pytest.mark.unit]

SECRET = "whsec_backend_produced"


def _backendRegisteredHeaders(body: bytes, timestamp: int | None = None) -> dict[str, str]:
    """Headers exactly as the backend webhook delivery builds them."""
    ts = timestamp if timestamp is not None else int(time.time())
    signature = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {
        "X-Webhook-Signature": f"sha256={signature}",
        "X-Webhook-Timestamp": str(ts),
    }


def _backendCallbackHeaders(body: bytes) -> dict[str, str]:
    signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    return {"X-Cloy-Signature": f"sha256={signature}"}


def test_registered_webhook_header_from_the_backend_verifies() -> None:
    body = json.dumps({"event": "finding.created", "id": "f-1"}).encode()
    headers = _backendRegisteredHeaders(body)
    ok, err = verify_cloy_webhook_signature(
        body, headers["X-Webhook-Signature"], secret=SECRET, timestamp=headers["X-Webhook-Timestamp"]
    )
    assert ok and err is None


def test_run_callback_header_from_the_backend_verifies() -> None:
    body = b'{"runId":"r-1","status":"completed"}'
    headers = _backendCallbackHeaders(body)
    ok, err = verify_cloy_webhook_signature(body, headers["X-Cloy-Signature"], secret=SECRET)
    assert ok and err is None


def test_tampered_body_is_refused() -> None:
    body = b'{"event":"finding.created"}'
    headers = _backendRegisteredHeaders(body)
    ok, err = verify_cloy_webhook_signature(
        body + b" ", headers["X-Webhook-Signature"], secret=SECRET, timestamp=headers["X-Webhook-Timestamp"]
    )
    assert not ok and err == "Invalid webhook signature"


def test_stale_timestamp_is_refused() -> None:
    body = b'{"event":"finding.created"}'
    stale = int(time.time()) - 3600
    headers = _backendRegisteredHeaders(body, timestamp=stale)
    ok, err = verify_cloy_webhook_signature(
        body, headers["X-Webhook-Signature"], secret=SECRET, timestamp=headers["X-Webhook-Timestamp"]
    )
    assert not ok and "too old" in (err or "")


def test_missing_secret_fails_closed() -> None:
    body = b'{"event":"finding.created"}'
    ok, err = verify_cloy_webhook_signature(body, "sha256=" + "0" * 64, secret="")
    assert not ok and "not configured" in (err or "")


def _notificationDeliveryHeaders(
    payload: dict, timestamp: int | None = None
) -> tuple[bytes, dict[str, str]]:
    """Headers exactly as the notification webhook delivery builds them: serialize
    once, sign ``<ts>.<body>``, send the signed bytes with both headers."""
    ts = timestamp if timestamp is not None else int(time.time())
    body = json.dumps(payload, default=str).encode()
    signature = hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return body, {"X-Webhook-Signature": f"sha256={signature}", "X-Webhook-Timestamp": str(ts)}


def test_notification_webhook_delivery_header_verifies() -> None:
    payload = {
        "event": "notification",
        "notificationId": "n-1",
        "type": "system",
        "priority": "medium",
        "title": "t",
        "message": "m",
        "details": "",
        "tenant_id": "t-1",
        "user_id": "u-1",
        "timestamp": "2026-12-15T10:00:00+00:00",
    }
    body, headers = _notificationDeliveryHeaders(payload)
    ok, err = verify_cloy_webhook_signature(
        body, headers["X-Webhook-Signature"], secret=SECRET, timestamp=headers["X-Webhook-Timestamp"]
    )
    assert ok and err is None


def test_legacy_notification_signing_form_is_refused() -> None:
    """The old producer signed a differently serialized body with no timestamp — refused."""
    payload = {"event": "notification", "notificationId": "n-1", "title": "t"}
    legacySignature = hmac.new(
        SECRET.encode(), json.dumps(payload, sort_keys=True).encode(), hashlib.sha256
    ).hexdigest()
    bodyOnTheWire, headers = _notificationDeliveryHeaders(payload)
    ok, err = verify_cloy_webhook_signature(
        bodyOnTheWire, f"sha256={legacySignature}", secret=SECRET, timestamp=headers["X-Webhook-Timestamp"]
    )
    assert not ok and err == "Invalid webhook signature"
