import asyncio
import asyncssh
import json
import secrets
import time
from typing import Optional
from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import NotFoundError, ValidationError, ConflictError
from app.core.logging import logger
from app.core.ssh_security import resolve_and_validate_host, get_known_hosts_file_path
from app.core.terminal_registry import terminal_registry
from app.drivers.base import BaseHypervisorDriver
from app.models.domain import (
    AuditStatus,
    SSHTestConnectionResponse,
    TerminalTicketResponse,
)
from app.providers.base_ssh import BaseSSHProvider
from app.repositories.audit_repo import AuditRepository
from app.services.credential_service import CredentialService


class TerminalService:
    def __init__(
        self,
        db: Session,
        ssh_provider: BaseSSHProvider,
        credential_service: Optional[CredentialService] = None,
        driver: Optional[BaseHypervisorDriver] = None,
    ):
        self.db = db
        self.ssh_provider = ssh_provider
        self.credential_service = credential_service or CredentialService(db)
        self.driver = driver

    async def _resolve_target_host(
        self,
        vmx_path: str,
        requested_host: Optional[str],
        host_override: Optional[str],
    ) -> str:
        """
        Determines and validates target host address with DNS rebinding and loopback protection.
        Priority:
        1. Requested host override from API request
        2. Configured host_override from stored VM credential
        3. Dynamic guest IP resolution from VMware Tools via hypervisor driver
        """
        # 1. Request host
        if requested_host:
            return resolve_and_validate_host(requested_host)

        # 2. Credential host_override
        if host_override:
            return resolve_and_validate_host(host_override)

        # 3. Dynamic guest IP discovery from VMware driver
        if self.driver:
            guest_ip = await self.driver.get_guest_ip(vmx_path)
            if guest_ip:
                return resolve_and_validate_host(guest_ip)

        raise ValidationError(
            "Could not determine VM guest IP address. Please ensure VMware Tools is running "
            "inside the guest OS, or specify a valid host_override in the VM SSH credentials."
        )

    async def test_ssh_connection(
        self,
        vm_id: int,
        host: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> SSHTestConnectionResponse:
        creds = self.credential_service.get_decrypted_credentials(vm_id)

        target_host = await self._resolve_target_host(
            vmx_path=creds["vmx_path"],
            requested_host=host,
            host_override=creds.get("host_override"),
        )
        timeout = timeout_seconds or settings.SSH_CONNECT_TIMEOUT_SECONDS

        start_time = time.perf_counter()
        result = await self.ssh_provider.test_connection(
            host=target_host,
            port=creds["port"],
            username=creds["username"],
            auth_type=creds["auth_type"],
            secret=creds["secret"],
            passphrase=creds["passphrase"],
            timeout=timeout,
        )
        duration_ms = (time.perf_counter() - start_time) * 1000

        user_tag = f"by user '{user_id}' " if user_id else ""
        AuditRepository.create_entry(
            db=self.db,
            action="SSH_TEST_CONNECTION",
            vm_id=vm_id,
            vm_name=creds.get("vm_name"),
            vmx_path=creds.get("vmx_path"),
            status=AuditStatus.SUCCESS if result.success else AuditStatus.FAILED,
            execution_time_ms=round(duration_ms, 2),
            error_message=None if result.success else result.message,
            client_ip=client_ip,
            details=f"Target: {target_host}:{creds['port']}, user: {creds['username']}, {user_tag}success: {result.success}",
        )

        return result

    async def trust_host_key(
        self,
        vm_id: int,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        host: Optional[str] = None,
    ) -> dict:
        """
        Retrieves the SSH public host key presented by the VM, appends it to known_hosts,
        and logs the administrative trust action to the audit log.
        """
        creds = self.credential_service.get_decrypted_credentials(vm_id)
        target_host = await self._resolve_target_host(
            vmx_path=creds["vmx_path"],
            requested_host=host,
            host_override=creds.get("host_override"),
        )
        port = creds.get("port", 22)

        try:
            host_key = await asyncssh.get_server_host_key(target_host, port)
        except Exception as e:
            raise ValidationError(
                f"Could not retrieve SSH public host key from {target_host}:{port}: {str(e)}"
            )

        known_hosts_path = get_known_hosts_file_path()
        exported = host_key.export_public_key("openssh").decode("utf-8").strip()

        # Cleanly replace any existing conflicting or outdated entries for this target host
        lines = []
        if known_hosts_path.exists():
            for line in known_hosts_path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if (
                    stripped
                    and not stripped.startswith(f"{target_host} ")
                    and not stripped.startswith(f"[{target_host}]:")
                ):
                    lines.append(stripped)
        lines.append(f"{target_host} {exported}")
        known_hosts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        AuditRepository.create_entry(
            db=self.db,
            action="SSH_HOST_KEY_TRUSTED",
            vm_id=vm_id,
            vm_name=creds.get("vm_name"),
            vmx_path=creds.get("vmx_path"),
            status=AuditStatus.SUCCESS,
            client_ip=client_ip,
            details=f"Host key for {target_host}:{port} trusted by user '{user_id}'",
        )

        return {
            "success": True,
            "host": target_host,
            "port": port,
            "fingerprint": host_key.get_fingerprint(),
            "message": f"Host key for {target_host} successfully trusted and registered.",
        }

    async def create_terminal_ticket(
        self,
        vm_id: int,
        user_id: str,
        client_ip: Optional[str] = None,
        session_token_id: Optional[str] = None,
    ) -> TerminalTicketResponse:
        # Verify credentials exist for this VM
        creds = self.credential_service.get_decrypted_credentials(vm_id)

        # Issue ticket bound to both vm_id, authenticated user_id, and session_token_id
        ticket = await terminal_registry.create_ticket(
            vm_id=vm_id,
            user_id=user_id,
            client_ip=client_ip,
            session_token_id=session_token_id,
        )

        AuditRepository.create_entry(
            db=self.db,
            action="SSH_TERMINAL_TICKET_ISSUED",
            vm_id=vm_id,
            vm_name=creds.get("vm_name"),
            vmx_path=creds.get("vmx_path"),
            status=AuditStatus.SUCCESS,
            client_ip=client_ip,
            details=f"Issued single-use ticket for VM ID {vm_id} to user '{user_id}', expires in {settings.TERMINAL_TICKET_TTL_SECONDS}s",
        )

        expires_in = max(1, int(ticket.expires_at - time.time()))
        ws_url = f"/api/v1/vms/{vm_id}/terminal/ws?ticket={ticket.ticket}"
        return TerminalTicketResponse(
            ticket=ticket.ticket,
            expires_in_seconds=expires_in,
            websocket_url=ws_url,
        )

    def validate_origin(self, websocket: WebSocket) -> bool:
        """Validates the Origin header against allowed origins to prevent CSWSH attacks."""
        origin = websocket.headers.get("origin")
        if not origin:
            # Direct non-browser clients or test clients may omit Origin
            return True
        origin_clean = origin.rstrip("/")
        if origin_clean in [o.rstrip("/") for o in settings.ALLOWED_ORIGINS]:
            return True

        # Allow local and private IP origins (LAN, VMware host-only / NAT adapters, loopback)
        try:
            import ipaddress
            from urllib.parse import urlparse
            parsed = urlparse(origin_clean)
            hostname = parsed.hostname
            if not hostname:
                return False
            if hostname in ("localhost", "127.0.0.1"):
                return True
            ip = ipaddress.ip_address(hostname)
            if ip.is_private or ip.is_loopback:
                return True
        except Exception:
            pass
        return False

    async def handle_websocket_session(
        self,
        websocket: WebSocket,
        vm_id: int,
        ticket_str: str,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> None:
        # 1. Validate Origin
        if not self.validate_origin(websocket):
            await websocket.close(code=1008, reason="Origin not allowed")
            return

        # 2. Validate and atomically consume single-use ticket bound to VM and User
        ticket = await terminal_registry.consume_ticket(ticket_str, vm_id, user_id=user_id)
        if not ticket:
            await websocket.close(code=1008, reason="Invalid, expired, or already used ticket")
            return

        # 2b. Authoritatively verify session and user active status in SQLite
        if ticket.session_token_id:
            try:
                from app.services.session_service import validate_session
                validate_session(self.db, ticket.session_token_id)
            except Exception:
                await websocket.close(code=1008, reason="User session revoked or expired")
                return
        elif ticket.user_id:
            try:
                from app.models.orm import UserRecord
                if ticket.user_id.isdigit():
                    u = self.db.query(UserRecord).filter_by(id=int(ticket.user_id)).first()
                else:
                    u = self.db.query(UserRecord).filter_by(username=ticket.user_id).first()
                if u and not u.is_active:
                    await websocket.close(code=1008, reason="User account is inactive")
                    return
            except Exception:
                pass

        # 3. Retrieve credentials and target host
        try:
            creds = self.credential_service.get_decrypted_credentials(vm_id)
            target_host = await self._resolve_target_host(
                vmx_path=creds["vmx_path"],
                requested_host=None,
                host_override=creds.get("host_override"),
            )
        except Exception as e:
            await websocket.close(code=1008, reason=f"Host/credential error: {str(e)}")
            return

        # 4. Accept WebSocket connection
        await websocket.accept()

        session_id = secrets.token_hex(8)
        ssh_session = None
        start_time = time.perf_counter()

        try:
            ssh_session = await self.ssh_provider.open_session(
                host=target_host,
                port=creds["port"],
                username=creds["username"],
                auth_type=creds["auth_type"],
                secret=creds["secret"],
                passphrase=creds["passphrase"],
                cols=80,
                rows=24,
                timeout=settings.SSH_CONNECT_TIMEOUT_SECONDS,
            )
        except Exception as e:
            AuditRepository.create_entry(
                db=self.db,
                action="SSH_TERMINAL_SESSION_CONNECT_FAILED",
                vm_id=vm_id,
                vm_name=creds.get("vm_name"),
                vmx_path=creds.get("vmx_path"),
                status=AuditStatus.FAILED,
                error_message=str(e),
                client_ip=client_ip,
                details=f"Failed to open SSH session for {target_host}:{creds['port']} by user '{ticket.user_id}'",
            )
            try:
                await websocket.send_text(json.dumps({"error": f"SSH connection failed: {str(e)}"}))
                await asyncio.sleep(0.05)
                await websocket.close(code=1011, reason=f"SSH connection failed: {str(e)}"[:120])
            except Exception:
                pass
            return

        # Register session in registry (enforces per-VM and per-User limits)
        try:
            active_session = await terminal_registry.register_session(
                session_id=session_id,
                vm_id=vm_id,
                user_id=ticket.user_id,
                client_ip=client_ip,
                ssh_session=ssh_session,
            )
        except ConflictError as e:
            await ssh_session.close()
            await websocket.close(code=1008, reason=str(e))
            return

        AuditRepository.create_entry(
            db=self.db,
            action="SSH_TERMINAL_SESSION_START",
            vm_id=vm_id,
            vm_name=creds.get("vm_name"),
            vmx_path=creds.get("vmx_path"),
            status=AuditStatus.SUCCESS,
            client_ip=client_ip,
            details=f"Started terminal session {session_id} for user '{ticket.user_id}' (SSH: {creds['username']})",
        )

        async def ssh_to_ws():
            """Streams data from SSH stdout/stderr to WebSocket client with backpressure."""
            try:
                while not ssh_session.is_closed:
                    data = await ssh_session.read(4096)
                    if not data:
                        logger.info("ssh_to_ws: EOF or empty data from ssh_session.read, breaking loop")
                        break
                    # Enforce 10-second timeout on websocket send for backpressure/unresponsive client protection
                    await asyncio.wait_for(websocket.send_bytes(data), timeout=10.0)
                    await terminal_registry.touch_session(session_id)
            except (asyncio.CancelledError, WebSocketDisconnect) as e:
                logger.info("ssh_to_ws caught %s", type(e).__name__)
            except asyncio.TimeoutError:
                logger.warning("ssh_to_ws: send timeout")
            except Exception as e:
                logger.error("ssh_to_ws unexpected error: %s", e)
            finally:
                logger.info("ssh_to_ws loop finished (is_closed=%s)", ssh_session.is_closed)

        async def ws_to_ssh():
            """Receives input and control frames from WebSocket and sends to SSH."""
            try:
                while not ssh_session.is_closed:
                    # Enforce idle timeout
                    message = await asyncio.wait_for(
                        websocket.receive(),
                        timeout=float(settings.TERMINAL_IDLE_TIMEOUT_SECONDS),
                    )
                    await terminal_registry.touch_session(session_id)

                    msg_type = message.get("type")
                    if msg_type == "websocket.disconnect":
                        logger.info("ws_to_ssh: received websocket.disconnect (code=%s)", message.get("code"))
                        break

                    # Handle binary data frame (limit 64KB)
                    bytes_data = message.get("bytes")
                    if bytes_data is not None:
                        if len(bytes_data) > 65536:
                            bytes_data = bytes_data[:65536]
                        ssh_session.write(bytes_data)
                        continue

                    # Handle text data / control frame
                    text_data = message.get("text")
                    if text_data is not None:
                        # Check for JSON control message
                        if text_data.startswith("{") and text_data.endswith("}"):
                            try:
                                ctrl = json.loads(text_data)
                                action = ctrl.get("action")
                                if action == "resize":
                                    cols = int(ctrl.get("cols", 80))
                                    rows = int(ctrl.get("rows", 24))
                                    if 10 <= cols <= 500 and 5 <= rows <= 200:
                                        ssh_session.resize(cols, rows)
                                    continue
                                elif action == "ping":
                                    await websocket.send_text(json.dumps({"action": "pong"}))
                                    continue
                            except (json.JSONDecodeError, ValueError):
                                pass

                        # Normal text input
                        raw_bytes = text_data.encode("utf-8")
                        if len(raw_bytes) > 65536:
                            raw_bytes = raw_bytes[:65536]
                        ssh_session.write(raw_bytes)

            except asyncio.TimeoutError:
                try:
                    await websocket.send_text(json.dumps({"info": "Session closed due to inactivity timeout."}))
                except Exception:
                    pass
            except (asyncio.CancelledError, WebSocketDisconnect) as e:
                logger.info("ws_to_ssh caught %s", type(e).__name__)
            except Exception as e:
                logger.error("ws_to_ssh unexpected error: %s", e)
            finally:
                logger.info("ws_to_ssh loop finished (is_closed=%s)", ssh_session.is_closed)

        task_ssh = asyncio.create_task(ssh_to_ws(), name="ssh_to_ws")
        task_ws = asyncio.create_task(ws_to_ssh(), name="ws_to_ssh")

        try:
            done, pending = await asyncio.wait(
                [task_ssh, task_ws],
                return_when=asyncio.FIRST_COMPLETED,
            )

            for d in done:
                logger.info("First completed task: %s, exception: %s", d.get_name(), d.exception())

            for task in pending:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        finally:
            # Guaranteed cleanup of active session and close SSH connection
            await terminal_registry.unregister_session(session_id)
            try:
                await websocket.close()
            except Exception:
                pass

        duration_sec = time.perf_counter() - start_time
        AuditRepository.create_entry(
            db=self.db,
            action="SSH_TERMINAL_SESSION_END",
            vm_id=vm_id,
            vm_name=creds.get("vm_name"),
            vmx_path=creds.get("vmx_path"),
            status=AuditStatus.SUCCESS,
            execution_time_ms=round(duration_sec * 1000, 2),
            client_ip=client_ip,
            details=f"Ended terminal session {session_id} for user '{ticket.user_id}', duration: {round(duration_sec, 1)}s",
        )
