"""Tests for VWSBackendClient route mapping, validation, and concurrency."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from vws_mcp.client import VWSBackendClient, VWSClientError


@pytest.mark.asyncio
async def test_all_10_client_endpoints_map_accurately():
    recorded = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded.append((request.method, str(request.url.raw_path.decode()), request.headers.get("authorization")))
        path = request.url.path
        if path == "/api/v1/vms":
            return httpx.Response(200, json=[{"id": 1, "name": "vm1"}])
        if path == "/api/v1/vms/1":
            return httpx.Response(200, json={"id": 1, "name": "vm1"})
        if path == "/api/v1/vms/1/status":
            return httpx.Response(200, json={"id": 1, "status": "running"})
        if path == "/api/v1/discovery/scan":
            return httpx.Response(200, json={"total_found": 1, "vms": []})
        if path == "/api/v1/vms/1/installation":
            return httpx.Response(200, json={"vm_id": 1, "status": "READY"})
        if path == "/api/v1/images":
            return httpx.Response(200, json={"total": 1, "images": []})
        if path == "/api/v1/images/1":
            return httpx.Response(200, json={"id": 1, "name": "ubuntu"})
        if path == "/api/v1/audit/logs":
            return httpx.Response(200, json=[{"id": 1, "action": "START"}])
        if path == "/api/v1/system/host-inventory":
            return httpx.Response(200, json={"hostname": "host1"})
        if path == "/api/v1/system/readiness":
            return httpx.Response(200, json={"overall_status": "PASS"})
        return httpx.Response(404, json={"detail": "Not found"})

    client = VWSBackendClient(transport=httpx.MockTransport(handler))
    tok = "user-jwt-token"

    assert await client.list_vms(tok, sync=False) == [{"id": 1, "name": "vm1"}]
    assert await client.get_vm(tok, vm_id=1, sync=True) == {"id": 1, "name": "vm1"}
    assert await client.get_vm_status(tok, vm_id=1) == {"id": 1, "status": "running"}
    assert await client.scan_discovery(tok, max_depth=3) == {"total_found": 1, "vms": []}
    assert await client.get_installation_status(tok, vm_id=1) == {"vm_id": 1, "status": "READY"}
    assert await client.list_images(tok) == {"total": 1, "images": []}
    assert await client.get_image(tok, image_id=1) == {"id": 1, "name": "ubuntu"}
    assert await client.list_audit_logs(tok, limit=25) == [{"id": 1, "action": "START"}]
    assert await client.get_host_inventory(tok) == {"hostname": "host1"}
    assert await client.get_readiness(tok) == {"overall_status": "PASS"}

    expected_paths = [
        ("GET", "/api/v1/vms?sync=false", f"Bearer {tok}"),
        ("GET", "/api/v1/vms/1?sync=true", f"Bearer {tok}"),
        ("GET", "/api/v1/vms/1/status", f"Bearer {tok}"),
        ("GET", "/api/v1/discovery/scan?max_depth=3", f"Bearer {tok}"),
        ("GET", "/api/v1/vms/1/installation", f"Bearer {tok}"),
        ("GET", "/api/v1/images", f"Bearer {tok}"),
        ("GET", "/api/v1/images/1", f"Bearer {tok}"),
        ("GET", "/api/v1/audit/logs?limit=25", f"Bearer {tok}"),
        ("GET", "/api/v1/system/host-inventory", f"Bearer {tok}"),
        ("GET", "/api/v1/system/readiness", f"Bearer {tok}"),
    ]
    assert recorded == expected_paths


@pytest.mark.asyncio
async def test_client_input_validation_rejects_invalid_params():
    client = VWSBackendClient(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))

    with pytest.raises(VWSClientError) as exc1:
        await client.get_vm("t", vm_id=0)
    assert exc1.value.status_code == 422

    with pytest.raises(VWSClientError) as exc2:
        await client.get_image("t", image_id=-5)
    assert exc2.value.status_code == 422

    with pytest.raises(VWSClientError) as exc3:
        await client.scan_discovery("t", max_depth=99)
    assert exc3.value.status_code == 422

    with pytest.raises(VWSClientError) as exc4:
        await client.list_audit_logs("t", limit=501)
    assert exc4.value.status_code == 422


@pytest.mark.asyncio
async def test_concurrent_requests_preserve_isolation():
    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        return httpx.Response(200, content=json.dumps([{"auth": auth}]).encode())

    client = VWSBackendClient(transport=httpx.MockTransport(handler))
    results = await asyncio.gather(
        client.list_vms("token-A"),
        client.list_vms("token-B"),
        client.list_vms("token-C"),
    )
    assert results == [
        [{"auth": "Bearer token-A"}],
        [{"auth": "Bearer token-B"}],
        [{"auth": "Bearer token-C"}],
    ]
