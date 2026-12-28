"""Async HTTP client communicating exclusively with the VWS FastAPI REST API."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

from vws_mcp.auth import redact_secrets
from vws_mcp.config import settings

logger = logging.getLogger("vws_mcp.client")


class VWSClientError(Exception):
    """Sanitized error raised when a VWS backend API call fails."""

    def __init__(self, status_code: int, error_code: str, message: str) -> None:
        self.status_code = status_code
        self.error_code = error_code
        self.message = redact_secrets(message)
        super().__init__(f"[{status_code} {error_code}] {self.message}")


class VWSBackendClient:
    """HTTP client forwarding the caller's Bearer token to the VWS FastAPI backend."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        connect_timeout: Optional[float] = None,
        request_timeout: Optional[float] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.base_url = (base_url or settings.VWS_API_BASE_URL).rstrip("/")
        self.timeout = httpx.Timeout(
            timeout=request_timeout if request_timeout is not None else settings.VWS_API_REQUEST_TIMEOUT_SECONDS,
            connect=connect_timeout if connect_timeout is not None else settings.VWS_API_CONNECT_TIMEOUT_SECONDS,
        )
        self._transport = transport

    @staticmethod
    def _validate_positive_id(value: int, field_name: str) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise VWSClientError(422, "ValidationError", f"{field_name} must be a positive integer (>= 1).")
        return value

    @staticmethod
    def _validate_int_range(value: int, field_name: str, min_val: int, max_val: int) -> int:
        if not isinstance(value, int) or isinstance(value, bool) or value < min_val or value > max_val:
            raise VWSClientError(
                422,
                "ValidationError",
                f"{field_name} must be between {min_val} and {max_val}.",
            )
        return value

    @staticmethod
    def _parse_error_response(response: httpx.Response) -> VWSClientError:
        status = response.status_code
        error_code = f"HTTP_{status}"
        message = f"VWS backend returned HTTP {status}."
        try:
            payload = response.json()
            if isinstance(payload, dict):
                error_code = str(payload.get("error") or error_code)
                raw_msg = payload.get("message") or payload.get("detail") or message
                if isinstance(raw_msg, list):
                    message = "Validation error in request parameters."
                else:
                    message = str(raw_msg)
        except Exception:
            pass

        if status == 401:
            error_code = "Unauthorized"
            if message == f"VWS backend returned HTTP {status}.":
                message = "Authentication failed: token is invalid, expired, or revoked."
        elif status == 403:
            error_code = "Forbidden"
        elif status == 404:
            error_code = "NotFound"
        elif status == 422:
            error_code = "ValidationError"
        elif status >= 500:
            error_code = "BackendServerError"
            message = f"VWS backend internal error (HTTP {status})."

        return VWSClientError(status_code=status, error_code=error_code, message=message)

    async def _request(
        self,
        method: str,
        path: str,
        bearer_token: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        request_timeout: Optional[float] = None,
    ) -> Any:
        headers = {
            "Authorization": f"Bearer {bearer_token}",
            "Accept": "application/json",
            "X-VWS-Channel": "mcp",
        }
        effective_timeout = (
            httpx.Timeout(timeout=request_timeout, connect=self.timeout.connect)
            if request_timeout is not None
            else self.timeout
        )
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=effective_timeout,
                transport=self._transport,
            ) as client:
                response = await client.request(
                    method,
                    path,
                    params=params,
                    json=json_body,
                    headers=headers,
                )
        except httpx.TimeoutException:
            logger.warning("Timeout calling VWS backend %s %s", method, path)
            raise VWSClientError(504, "BackendTimeout", f"Timed out waiting for VWS backend on {method} {path}.")
        except httpx.RequestError as exc:
            logger.warning("Connection error calling VWS backend %s %s: %s", method, path, type(exc).__name__)
            raise VWSClientError(
                503,
                "BackendUnavailable",
                f"VWS backend at {self.base_url} is unavailable.",
            )

        if response.status_code >= 400:
            raise self._parse_error_response(response)

        try:
            return response.json()
        except Exception:
            raise VWSClientError(502, "InvalidBackendResponse", "VWS backend returned non-JSON response.")

    async def _get(
        self,
        path: str,
        bearer_token: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> Any:
        return await self._request("GET", path, bearer_token, params=params)

    async def list_vms(self, bearer_token: str, sync: bool = True) -> List[Dict[str, Any]]:
        return await self._get("/api/v1/vms", bearer_token, params={"sync": str(bool(sync)).lower()})

    async def get_vm(self, bearer_token: str, vm_id: int, sync: bool = True) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._get(f"/api/v1/vms/{vm_id}", bearer_token, params={"sync": str(bool(sync)).lower()})

    async def get_vm_status(self, bearer_token: str, vm_id: int) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._get(f"/api/v1/vms/{vm_id}/status", bearer_token)

    async def scan_discovery(self, bearer_token: str, max_depth: int = 5) -> Dict[str, Any]:
        self._validate_int_range(max_depth, "max_depth", 1, 10)
        return await self._get("/api/v1/discovery/scan", bearer_token, params={"max_depth": max_depth})

    async def get_installation_status(self, bearer_token: str, vm_id: int) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._get(f"/api/v1/vms/{vm_id}/installation", bearer_token)

    async def list_images(self, bearer_token: str) -> Dict[str, Any]:
        return await self._get("/api/v1/images", bearer_token)

    async def get_image(self, bearer_token: str, image_id: int) -> Dict[str, Any]:
        self._validate_positive_id(image_id, "image_id")
        return await self._get(f"/api/v1/images/{image_id}", bearer_token)

    async def list_audit_logs(self, bearer_token: str, limit: int = 50) -> List[Dict[str, Any]]:
        self._validate_int_range(limit, "limit", 1, 500)
        return await self._get("/api/v1/audit/logs", bearer_token, params={"limit": limit})

    async def get_host_inventory(self, bearer_token: str) -> Dict[str, Any]:
        return await self._get("/api/v1/system/host-inventory", bearer_token)

    async def get_readiness(self, bearer_token: str) -> Dict[str, Any]:
        return await self._get("/api/v1/system/readiness", bearer_token)

    async def verify_session(self, bearer_token: str) -> Dict[str, Any]:
        return await self._get("/api/v1/auth/me", bearer_token)

    async def start_vm(self, bearer_token: str, vm_id: int, gui: bool = False) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/start",
            bearer_token,
            json_body={"gui": bool(gui)},
        )

    async def stop_vm(
        self,
        bearer_token: str,
        vm_id: int,
        mode: str = "soft",
        confirm: bool = False,
    ) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        if mode not in ("soft", "hard"):
            raise VWSClientError(422, "ValidationError", "mode must be 'soft' or 'hard'.")
        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/stop",
            bearer_token,
            json_body={"mode": mode, "confirm": bool(confirm)},
        )

    async def restart_vm(self, bearer_token: str, vm_id: int) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/restart",
            bearer_token,
            json_body={},
        )

    async def reset_vm(self, bearer_token: str, vm_id: int, confirm: bool = False) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/reset",
            bearer_token,
            json_body={"confirm": bool(confirm)},
        )

    async def suspend_vm(self, bearer_token: str, vm_id: int, mode: str = "soft") -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        if mode not in ("soft", "hard"):
            raise VWSClientError(422, "ValidationError", "mode must be 'soft' or 'hard'.")
        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/suspend",
            bearer_token,
            json_body={"mode": mode},
        )

    async def update_vm_hardware(
        self,
        bearer_token: str,
        vm_id: int,
        cpus: Optional[int] = None,
        memory_mb: Optional[int] = None,
        disk_gb: Optional[int] = None,
    ) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        payload: Dict[str, Any] = {}
        if cpus is not None:
            payload["cpus"] = self._validate_int_range(cpus, "cpus", 1, 64)
        if memory_mb is not None:
            mem = self._validate_int_range(memory_mb, "memory_mb", 128, 65536)
            if mem % 4 != 0:
                raise VWSClientError(422, "ValidationError", "memory_mb must be a multiple of 4.")
            payload["memory_mb"] = mem
        if disk_gb is not None:
            payload["disk_gb"] = self._validate_int_range(disk_gb, "disk_gb", 1, 2048)
        if not payload:
            raise VWSClientError(
                422,
                "ValidationError",
                "At least one hardware field (cpus, memory_mb, or disk_gb) must be specified.",
            )
        return await self._request(
            "PATCH",
            f"/api/v1/vms/{vm_id}/hardware",
            bearer_token,
            json_body=payload,
        )

    async def register_vm(
        self,
        bearer_token: str,
        vmx_path: str,
        name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Dict[str, Any]:
        clean_path = (vmx_path or "").strip()
        if not clean_path:
            raise VWSClientError(422, "ValidationError", "vmx_path must be a non-empty string.")
        payload: Dict[str, Any] = {"vmx_path": clean_path}
        if name is not None:
            payload["name"] = name
        if description is not None:
            payload["description"] = description
        return await self._request(
            "POST",
            "/api/v1/vms/register",
            bearer_token,
            json_body=payload,
        )

    async def exec_guest_command(
        self,
        bearer_token: str,
        vm_id: int,
        command: str,
        working_dir: Optional[str] = None,
        timeout_seconds: int = 30,
        max_output_bytes: int = 65536,
        sudo: bool = False,
        confirm: bool = False,
        host: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._validate_positive_id(vm_id, "vm_id")
        clean_cmd = (command or "").strip()
        if not clean_cmd or len(clean_cmd) > 4096 or "\x00" in clean_cmd:
            raise VWSClientError(422, "ValidationError", "command must be a non-empty string (1..4096 chars).")

        self._validate_int_range(timeout_seconds, "timeout_seconds", 1, 300)
        self._validate_int_range(max_output_bytes, "max_output_bytes", 1024, 262144)

        payload: Dict[str, Any] = {
            "command": clean_cmd,
            "timeout_seconds": timeout_seconds,
            "max_output_bytes": max_output_bytes,
            "sudo": bool(sudo),
            "confirm": bool(confirm),
        }
        if working_dir is not None:
            wd = working_dir.strip()
            if not wd or not wd.startswith("/") or any(c in wd for c in ("\x00", "\r", "\n")):
                raise VWSClientError(
                    422,
                    "ValidationError",
                    "working_dir must be a valid absolute POSIX path starting with '/'.",
                )
            payload["working_dir"] = wd
        if host is not None:
            clean_host = host.strip()
            if clean_host:
                payload["host"] = clean_host

        return await self._request(
            "POST",
            f"/api/v1/vms/{vm_id}/ssh/exec",
            bearer_token,
            json_body=payload,
            request_timeout=float(timeout_seconds) + 10.0,
        )
