"""Tests for error mapping, backend unavailability, and secret redaction."""

from __future__ import annotations

import logging

import httpx
import pytest

from vws_mcp.auth import redact_secrets
from vws_mcp.client import VWSBackendClient, VWSClientError


def test_secret_redaction_strips_bearer_and_jwt_strings():
    sample = "Failed with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig123456"
    redacted = redact_secrets(sample)
    assert "sig123456" not in redacted
    assert "eyJhbGciOi" not in redacted
    assert "Bearer [REDACTED]" in redacted


@pytest.mark.asyncio
async def test_error_status_mapping_404_422_5xx_and_unavailable(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/vms/999":
            return httpx.Response(404, json={"error": "VMNotFoundError", "message": "VM 999 not found."})
        if request.url.path == "/api/v1/audit/logs":
            return httpx.Response(422, json={"detail": [{"loc": ["query", "limit"], "msg": "bad"}]})
        if request.url.path == "/api/v1/images":
            return httpx.Response(500, json={"detail": "Internal traceback Bearer secret-token-xyz"})
        raise httpx.ConnectError("Connection refused", request=request)

    client = VWSBackendClient(transport=httpx.MockTransport(handler))
    secret_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.secretSig"

    with pytest.raises(VWSClientError) as e404:
        await client.get_vm(secret_jwt, vm_id=999)
    assert e404.value.status_code == 404
    assert secret_jwt not in str(e404.value)

    with pytest.raises(VWSClientError) as e422:
        await client.list_audit_logs(secret_jwt, limit=10)
    assert e422.value.status_code == 422

    with pytest.raises(VWSClientError) as e500:
        await client.list_images(secret_jwt)
    assert e500.value.status_code == 500
    assert "secret-token-xyz" not in e500.value.message

    with caplog.at_level(logging.WARNING):
        with pytest.raises(VWSClientError) as e503:
            await client.get_readiness(secret_jwt)
        assert e503.value.status_code == 503
        assert "unavailable" in e503.value.message.lower()

    for record in caplog.records:
        assert secret_jwt not in record.getMessage()
