"""
P6.3 — Ubuntu Machine Image Builder & Capture Orchestration.

Drives the full AMI-style Ubuntu Server 24.04 image lifecycle:
1. Temporary builder VM provisioning via existing P5 ISO Autoinstall.
2. Minimal guest package verification (openssh-server, open-vm-tools, cloud-init).
3. Guest identity cleanup & sysprep (machine-id, cloud-init, SSH host keys, builder user).
4. Clean shutdown & independent VMDK capture (vmware-vdiskmanager -r ... -t 0).
5. Disposable candidate validation VM boot + cloud-init + unique identity verification.
6. Safe cleanup of VWS-owned temporary resources and publication to AVAILABLE.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid
import asyncssh
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.exceptions import ConflictError, NotFoundError, SecurityValidationError, ValidationError
from app.core.logging import logger
from app.core.security import is_path_within_allowed
from app.core.ssh_security import get_known_hosts_file_path
from app.drivers.base import BaseHypervisorDriver
from app.drivers.vmx_generator import generate_vmx_content, get_primary_vmdk_info
from app.models.domain import (
    AuditStatus,
    AutoinstallProvisionConfig,
    ImageBuildStatus,
    ImageStatus,
    ImageValidationStatus,
    InstallationStatus,
    MachineImageBuildRequest,
    MachineImageCreateRequest,
    MachineImageStateUpdateRequest,
    NetworkMode,
    PowerMode,
    ProvisionVMRequest,
    SSHAuthType,
    VMStatus,
)
from app.models.orm import MachineImageBuildRecord, MachineImageRecord, VMInstallationRecord, VMRecord
from app.repositories.audit_repo import AuditRepository
from app.repositories.vm_repo import VMRepository
from app.services.cloud_init_config import CloudInitConfigService, CloudInitInput
from app.services.credential_service import CredentialService
from app.services.image_service import ImageService
from app.services.image_storage import ImageStorageManager
from app.services.installation_orchestrator import (
    InstallationOrchestrator,
    _get_vmx_mac_address,
    _lookup_ip_from_arp_table,
    _lookup_ip_from_vmware_dhcp_leases,
    _wait_for_vm_in_vmrun_list,
    _wait_tcp_port,
)
from app.core.ssh_security import resolve_and_validate_host
from app.services.provisioning_service import VMProvisioningService
from app.services.seed_iso_builder import SeedISOBuilder

NON_TERMINAL_BUILD_STATUSES = {
    ImageBuildStatus.BUILD_PENDING.value,
    ImageBuildStatus.BUILDING_VM.value,
    ImageBuildStatus.INSTALLING_OS.value,
    ImageBuildStatus.PREPARING_GUEST.value,
    ImageBuildStatus.CAPTURING_DISK.value,
    ImageBuildStatus.VALIDATING_IMAGE.value,
}

REQUIRED_GUEST_PACKAGES = ("openssh-server", "open-vm-tools", "cloud-init")


def _compute_sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ImageBuilderService:
    """Orchestrates building, capturing, validating, and publishing minimal Ubuntu machine images."""

    def __init__(
        self,
        driver: BaseHypervisorDriver,
        storage_manager: Optional[ImageStorageManager] = None,
    ):
        self._driver = driver
        self._storage = storage_manager or ImageStorageManager()

    def _resolve_vm_storage_dir(self, requested_dir: Optional[str]) -> Path:
        if requested_dir:
            candidate = Path(requested_dir).resolve()
            if not is_path_within_allowed(candidate, settings.ALLOWED_VM_DIRECTORIES):
                raise SecurityValidationError(
                    f"Storage directory '{candidate}' is outside approved VM storage directories."
                )
            return candidate
        if not settings.ALLOWED_VM_DIRECTORIES:
            raise ValidationError("No approved VM storage directories are configured.")
        return settings.ALLOWED_VM_DIRECTORIES[0].resolve()

    async def _ssh_exec(
        self,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        command: str,
        timeout: int = 120,
        input_data: Optional[str] = None,
    ) -> Tuple[int, str, str]:
        known_hosts_path = get_known_hosts_file_path()
        async with asyncssh.connect(
            host=host,
            port=port,
            username=username,
            password=password,
            known_hosts=str(known_hosts_path),
            connect_timeout=settings.SSH_CONNECT_TIMEOUT_SECONDS,
        ) as conn:
            res = await asyncio.wait_for(
                conn.run(command, input=input_data, check=False),
                timeout=timeout,
            )
            return res.exit_status or 0, (res.stdout or "").strip(), (res.stderr or "").strip()

    async def _resolve_ip_by_vmx(self, vmx_path: str, timeout: int = 180) -> str:
        """Resolves guest IP for an unregistered disposable validation VM via DHCP lease -> vmrun -> ARP."""
        min_start_utc = datetime.now(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            mac = _get_vmx_mac_address(vmx_path)
            if mac:
                lease_ip = _lookup_ip_from_vmware_dhcp_leases(mac, min_start_utc=min_start_utc)
                if lease_ip:
                    try:
                        validated = resolve_and_validate_host(lease_ip)
                        logger.info("[image-builder] Validation VM IP from DHCP lease (%s): %s", mac, validated)
                        return validated
                    except Exception:
                        pass
            try:
                ip = await self._driver.get_guest_ip(vmx_path)
                if ip and ip.strip():
                    validated = resolve_and_validate_host(ip.strip())
                    logger.info("[image-builder] Validation VM IP from vmrun: %s", validated)
                    return validated
            except Exception:
                pass
            if mac:
                arp_ip = await _lookup_ip_from_arp_table(mac)
                if arp_ip:
                    try:
                        validated = resolve_and_validate_host(arp_ip)
                        logger.info("[image-builder] Validation VM IP from ARP MAC match (%s): %s", mac, validated)
                        return validated
                    except Exception:
                        pass
            await asyncio.sleep(3)
        raise RuntimeError(f"Could not resolve guest IP for validation VM within {timeout}s.")

    async def _trust_host_key_for_host(self, host: str, port: int = 22) -> None:
        from app.core.ssh_security import register_known_host, validate_ssh_port

        target_host = resolve_and_validate_host(host)
        target_port = validate_ssh_port(port)

        try:
            host_key = await asyncio.wait_for(
                asyncssh.get_server_host_key(target_host, target_port),
                timeout=settings.SSH_CONNECT_TIMEOUT_SECONDS,
            )
        except Exception as exc:
            raise RuntimeError(
                f"Failed to retrieve SSH host public key from {target_host}:{target_port}: {exc}"
            ) from exc

        if host_key is None:
            raise RuntimeError(f"SSH server at {target_host}:{target_port} returned no host public key.")

        exported = host_key.export_public_key("openssh").decode("utf-8").strip()
        fingerprint = host_key.get_fingerprint()
        if not exported or not fingerprint:
            raise RuntimeError(f"Invalid SSH host key or fingerprint from {target_host}:{target_port}.")

        register_known_host(target_host, target_port, exported)
        logger.info("[image-builder] Trusted SSH host key for %s:%d (%s)", target_host, target_port, fingerprint)

    async def _cleanup_owned_vm_resources(
        self,
        db: Session,
        *,
        vm_id: Optional[int],
        vmx_path_str: Optional[str],
        label: str,
    ) -> Optional[str]:
        """
        Safely stops and removes ONLY VMs whose ownership is verified via
        persisted build records and approved VM storage directories.
        Returns an error string if cleanup failed, or None on success.
        """
        if not vmx_path_str and not vm_id:
            return None

        errors: list[str] = []
        if vmx_path_str:
            try:
                vmx_path = Path(vmx_path_str).resolve()
                if not is_path_within_allowed(vmx_path, settings.ALLOWED_VM_DIRECTORIES):
                    logger.warning(
                        "[image-builder] Refusing cleanup of %s path outside allowed directories: %s",
                        label,
                        vmx_path,
                    )
                    return f"{label} path outside allowed directories: {vmx_path}"

                try:
                    status = await self._driver.get_vm_status(str(vmx_path))
                    if status != VMStatus.STOPPED:
                        await self._driver.stop(str(vmx_path), mode=PowerMode.HARD)
                        await _wait_for_vm_in_vmrun_list(
                            self._driver, str(vmx_path), timeout=20, should_appear=False, poll_interval=1
                        )
                except Exception as exc:
                    logger.debug("[image-builder] Stop during %s cleanup: %s", label, exc)

                vm_dir = vmx_path.parent
                if vm_dir.exists() and is_path_within_allowed(vm_dir, settings.ALLOWED_VM_DIRECTORIES):
                    shutil.rmtree(vm_dir, ignore_errors=False)
            except Exception as exc:
                msg = f"{label} filesystem cleanup failed ({vmx_path_str}): {exc}"
                logger.warning("[image-builder] %s", msg)
                errors.append(msg)

        if vm_id is not None:
            try:
                vm_rec = VMRepository.get_by_id(db, vm_id)
                if vm_rec:
                    if not vmx_path_str or Path(vm_rec.vmx_path).resolve() == Path(vmx_path_str).resolve():
                        db.delete(vm_rec)
                        db.commit()
            except Exception as exc:
                db.rollback()
                msg = f"{label} DB cleanup failed (VM ID {vm_id}): {exc}"
                logger.warning("[image-builder] %s", msg)
                errors.append(msg)

        return "; ".join(errors) if errors else None

    def _update_build(
        self,
        db: Session,
        build: MachineImageBuildRecord,
        *,
        status: Optional[ImageBuildStatus] = None,
        phase_detail: Optional[str] = None,
        error_message: Optional[str] = None,
        completed: bool = False,
    ) -> None:
        if status is not None:
            build.status = status.value
        if phase_detail is not None:
            build.phase_detail = phase_detail
        if error_message is not None:
            build.error_message = error_message
        if completed:
            build.completed_at = _utc_now()
        db.commit()
        db.refresh(build)

    async def run_build(
        self,
        build_id: int,
        req: MachineImageBuildRequest,
        *,
        user_id: Optional[str] = None,
        client_ip: Optional[str] = None,
    ) -> None:
        db = SessionLocal()
        build: Optional[MachineImageBuildRecord] = None
        image_svc = ImageService(db=db, driver=self._driver, storage_manager=self._storage)
        prov_svc = VMProvisioningService(driver=self._driver)
        orchestrator = InstallationOrchestrator(driver=self._driver)
        builder_username = "vwsbuilder"
        builder_password = secrets.token_urlsafe(18)

        audit_entry = AuditRepository.create_entry(
            db=db,
            action="image_build",
            status=AuditStatus.IN_PROGRESS,
            vm_name=f"{req.name}:{req.image_version}",
            vmx_path=req.iso_path,
            client_ip=client_ip,
            details=f"Started machine image build ID={build_id} by user={user_id or 'system'}",
        )
        t_start = time.perf_counter()

        try:
            build = db.query(MachineImageBuildRecord).filter_by(id=build_id).first()
            if not build:
                raise NotFoundError(f"Image build ID {build_id} not found.")

            storage_dir = self._resolve_vm_storage_dir(req.storage_directory)
            from app.services.worker_runtime import assert_image_builder_runtime_ready
            assert_image_builder_runtime_ready()

            builder_name = f"vws-img-builder-{build_id}-{uuid.uuid4().hex[:6]}"
            builder_hostname = f"vws-builder-{build_id}"

            # 1. Provision temporary builder VM via existing P5 ISO Autoinstall
            self._update_build(
                db,
                build,
                status=ImageBuildStatus.BUILDING_VM,
                phase_detail="Provisioning temporary Ubuntu 24.04 builder VM via ISO Autoinstall",
            )

            prov_req = ProvisionVMRequest(
                name=builder_name,
                description=f"Temporary VWS image builder for {req.name}:{req.image_version}",
                guest_os="ubuntu-64",
                storage_directory=str(storage_dir),
                cpus=req.cpus,
                memory_mb=req.memory_mb,
                disk_gb=req.disk_gb,
                network_mode=req.network_mode,
                iso_path=req.iso_path,
                start_after_creation=True,
                autoinstall=AutoinstallProvisionConfig(
                    enabled=True,
                    real_name="VWS Builder",
                    hostname=builder_hostname,
                    username=builder_username,
                    password=builder_password,
                ),
            )
            prov_res = await prov_svc.provision_vm(
                db=db,
                req=prov_req,
                user_id=user_id,
                client_ip=client_ip,
            )
            build.builder_vm_id = prov_res.vm.id
            build.builder_vmx_path = prov_res.vm.vmx_path
            if prov_res.start_error:
                raise RuntimeError(
                    f"Builder VM provisioning failed to start Autoinstall orchestration: {prov_res.start_error}"
                )
            if prov_res.installation is None:
                raise RuntimeError("Builder VM provisioning did not initialize an Autoinstall installation record.")
            self._update_build(
                db,
                build,
                status=ImageBuildStatus.INSTALLING_OS,
                phase_detail=f"Builder VM '{builder_name}' (ID {prov_res.vm.id}) installing Ubuntu 24.04",
            )

            # 2. Wait for P5 InstallationOrchestrator to reach READY
            deadline = time.monotonic() + settings.AUTOINSTALL_INSTALL_TIMEOUT_SECONDS + settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS
            while time.monotonic() < deadline:
                db.expire_all()
                inst = db.query(VMInstallationRecord).filter_by(vm_id=prov_res.vm.id).first()
                if inst and inst.status == InstallationStatus.READY:
                    break
                if inst and inst.status == InstallationStatus.FAILED:
                    raise RuntimeError(f"Builder VM Autoinstall failed: {inst.error_message}")
                await asyncio.sleep(5)
            else:
                raise RuntimeError("Builder VM Autoinstall timed out before reaching READY.")

            # 3. Connect via SSH, verify/install minimal packages, inspect & scrub guest identity
            self._update_build(
                db,
                build,
                status=ImageBuildStatus.PREPARING_GUEST,
                phase_detail="Verifying minimal guest packages and preparing guest identity cleanup",
            )

            builder_ip, builder_port = await orchestrator._resolve_guest_host(
                prov_res.vm.id,
                db,
                timeout=settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS,
            )
            await _wait_tcp_port(builder_ip, builder_port, timeout=60)
            await orchestrator._trust_host_key_safe(prov_res.vm.id, builder_ip, db)

            decrypted = CredentialService(db).get_decrypted_credentials(prov_res.vm.id)
            ssh_user = decrypted["username"]
            ssh_pass = decrypted["secret"]

            # Verify / install minimal packages (openssh-server, open-vm-tools, cloud-init)
            pkg_cmd = (
                "sudo -S -p '' bash -c '"
                "dpkg -s openssh-server open-vm-tools cloud-init >/dev/null 2>&1 || "
                "(apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server open-vm-tools cloud-init); "
                "dpkg-query -W -f=\"\\${Package}=\\${Version};\" openssh-server open-vm-tools cloud-init"
                "'"
            )
            rc, pkg_out, pkg_err = await self._ssh_exec(
                host=builder_ip,
                port=builder_port,
                username=ssh_user,
                password=ssh_pass,
                command=pkg_cmd,
                timeout=300,
                input_data=f"{ssh_pass}\n",
            )
            if rc != 0:
                raise RuntimeError(f"Minimal package verification/install failed (exit={rc}): {pkg_err or pkg_out}")
            build.installed_packages = pkg_out
            db.commit()

            # Capture builder baseline machine-id & SSH host key for post-capture uniqueness check
            _, builder_machine_id, _ = await self._ssh_exec(
                host=builder_ip, port=builder_port, username=ssh_user, password=ssh_pass,
                command="cat /etc/machine-id", timeout=15,
            )
            _, builder_host_pubkey, _ = await self._ssh_exec(
                host=builder_ip, port=builder_port, username=ssh_user, password=ssh_pass,
                command="cat /etc/ssh/ssh_host_ed25519_key.pub", timeout=15,
            )

            # Confirm sshd config and cloud-init binary before removing SSH host keys
            rc_chk, _, err_chk = await self._ssh_exec(
                host=builder_ip, port=builder_port, username=ssh_user, password=ssh_pass,
                command="sudo -S -p '' bash -c 'sshd -t && command -v cloud-init >/dev/null && command -v ssh-keygen >/dev/null'",
                timeout=30,
                input_data=f"{ssh_pass}\n",
            )
            if rc_chk != 0:
                raise RuntimeError(f"Pre-sysprep validation failed; aborting before key removal: {err_chk}")

            # Perform safe guest cleanup synchronously (with set -e), then detached userdel + poweroff
            cleanup_script = (
                "sudo -S -p '' bash -c '"
                "set -e; "
                "rm -f /var/lib/vws-autoinstall-complete /var/lib/vws-cloud-init-complete; "
                "rm -f /etc/ssh/sshd_config.d/60-vws-pwauth.conf; "
                "rm -f /etc/systemd/system/vws-open-vm-tools.service && systemctl daemon-reload; "
                "cloud-init clean --logs --seed; "
                "rm -rf /var/lib/cloud/instances/* /var/lib/cloud/instance /var/lib/cloud/data/*; "
                "truncate -s 0 /etc/machine-id; "
                "ln -sf /etc/machine-id /var/lib/dbus/machine-id; "
                "rm -f /etc/ssh/ssh_host_*; "
                "rm -rf /tmp/* /var/tmp/* /root/.bash_history; "
                "truncate -s 0 /var/log/wtmp /var/log/btmp /var/log/lastlog || true; "
                "apt-get clean; "
                "sync; "
                f"nohup bash -c \"sleep 2; userdel -rf {builder_username} || true; sync; systemctl poweroff\" >/dev/null 2>&1 &"
                "'"
            )
            rc_clean, out_clean, err_clean = await self._ssh_exec(
                host=builder_ip,
                port=builder_port,
                username=ssh_user,
                password=ssh_pass,
                command=cleanup_script,
                timeout=60,
                input_data=f"{ssh_pass}\n",
            )
            if rc_clean != 0:
                raise RuntimeError(f"Guest sysprep failed (exit={rc_clean}): {err_clean or out_clean}")

            # 4. Wait until VMware confirms builder VM is powered off & unlocked
            powered_off = await _wait_for_vm_in_vmrun_list(
                self._driver,
                prov_res.vm.vmx_path,
                timeout=120,
                should_appear=False,
                poll_interval=3,
            )
            if not powered_off:
                raise RuntimeError("Builder VM did not power off cleanly after guest cleanup.")
            await orchestrator._wait_for_vmx_unlocked(prov_res.vm.vmx_path, timeout=20.0)

            # 5. Capture candidate VMDK via P6.2 independent clone operation
            self._update_build(
                db,
                build,
                status=ImageBuildStatus.CAPTURING_DISK,
                phase_detail="Capturing independent monolithicSparse VMDK via vmware-vdiskmanager",
            )
            builder_vmdk, _ = get_primary_vmdk_info(Path(prov_res.vm.vmx_path))
            if not builder_vmdk or not builder_vmdk.exists():
                raise RuntimeError("Could not locate builder VM primary VMDK for capture.")

            img_resp = image_svc.register_image_metadata(
                MachineImageCreateRequest(
                    name=req.name,
                    description=req.description,
                    os_type="ubuntu-64",
                    os_version="24.04",
                    image_version=req.image_version,
                    virtual_disk_size=req.disk_gb,
                ),
                user_id=user_id,
                client_ip=client_ip,
            )
            build.image_id = img_resp.id
            db.commit()

            candidate_vmdk = Path(img_resp.disk_path)
            t_cap_start = time.perf_counter()
            cap_info = await self._driver.clone_disk_independent(
                source_vmdk=builder_vmdk,
                dest_vmdk=candidate_vmdk,
                timeout=settings.IMAGE_CLONE_TIMEOUT_SECONDS,
            )
            capture_secs = round(time.perf_counter() - t_cap_start, 2)
            sha256 = await asyncio.to_thread(_compute_sha256_file, candidate_vmdk)
            self._storage.protect_published_image(candidate_vmdk)

            build.capture_duration_seconds = capture_secs
            build.checksum_sha256 = sha256
            build.virtual_disk_size = cap_info["virtual_size_gb"]
            build.physical_disk_size = cap_info["physical_size_bytes"]
            db.commit()

            image_svc.transition_state(
                img_resp.id,
                MachineImageStateUpdateRequest(
                    status=ImageStatus.VALIDATING,
                    physical_disk_size=cap_info["physical_size_bytes"],
                    checksum_sha256=sha256,
                ),
                user_id=user_id,
                client_ip=client_ip,
            )

            # 6. Validate candidate image via disposable validation VM
            self._update_build(
                db,
                build,
                status=ImageBuildStatus.VALIDATING_IMAGE,
                phase_detail="Booting disposable validation VM to verify cloud-init and identity reset",
            )
            val_dir = (storage_dir / f"vws-img-val-{build_id}-{uuid.uuid4().hex[:6]}").resolve()
            val_dir.mkdir(parents=True, exist_ok=False)
            val_vmx = (val_dir / "validate.vmx").resolve()
            val_vmdk = (val_dir / "validate.vmdk").resolve()
            build.validation_vmx_path = str(val_vmx)
            db.commit()

            await self._driver.clone_disk_independent(
                source_vmdk=candidate_vmdk,
                dest_vmdk=val_vmdk,
                timeout=settings.IMAGE_CLONE_TIMEOUT_SECONDS,
            )

            val_username = "vwsval"
            val_password = secrets.token_urlsafe(18)
            val_hostname = f"vws-val-{build_id}"
            ci_bundle = CloudInitConfigService().generate_bundle(
                CloudInitInput(
                    vm_id=build_id,
                    hostname=val_hostname,
                    username=val_username,
                    real_name="VWS Validator",
                    password=val_password,
                    allow_ssh_password=True,
                )
            )
            val_seed = SeedISOBuilder().build_seed_iso(vm_dir=val_dir, bundle=ci_bundle)

            val_vmx_text = generate_vmx_content(
                display_name=val_hostname,
                guest_os="ubuntu-64",
                cpus=req.cpus,
                memory_mb=req.memory_mb,
                disk_filename="validate.vmdk",
                network_type=req.network_mode.value,
                iso_path=None,
                seed_iso_path=val_seed.iso_path,
                boot_order="hdd,cdrom",
            )
            val_vmx_text += 'uuid.action = "create"\n'
            val_vmx.write_text(val_vmx_text, encoding="utf-8")

            await self._driver.start(str(val_vmx), gui=False)
            val_ip = await self._resolve_ip_by_vmx(
                str(val_vmx),
                timeout=settings.AUTOINSTALL_VERIFY_TIMEOUT_SECONDS,
            )
            val_port = 22
            await _wait_tcp_port(val_ip, val_port, timeout=90)
            await self._trust_host_key_for_host(val_ip, val_port)

            # Wait for cloud-init completion & verify unique machine-id, SSH host keys, hostname, no builder user
            verify_cmd = (
                "cloud-init status --wait >/dev/null 2>&1; "
                "test -f /var/lib/vws-cloud-init-complete && "
                "test ! -f /var/lib/vws-autoinstall-complete && "
                f"! id {builder_username} >/dev/null 2>&1 && "
                "echo \"HOST=$(hostname)\" && "
                "echo \"MID=$(cat /etc/machine-id)\" && "
                "echo \"KEY=$(cat /etc/ssh/ssh_host_ed25519_key.pub)\""
            )
            rc_val, out_val, err_val = await self._ssh_exec(
                host=val_ip,
                port=val_port,
                username=val_username,
                password=val_password,
                command=verify_cmd,
                timeout=180,
            )
            if rc_val != 0:
                raise RuntimeError(f"Candidate image validation checks failed (exit={rc_val}): {err_val or out_val}")

            kv = dict(line.split("=", 1) for line in out_val.splitlines() if "=" in line)
            if kv.get("HOST") != val_hostname:
                raise RuntimeError(f"Validation hostname mismatch: expected '{val_hostname}', got '{kv.get('HOST')}'.")
            val_mid = kv.get("MID", "").strip()
            if len(val_mid) != 32 or val_mid == builder_machine_id.strip():
                raise RuntimeError("Validation VM machine-id was not regenerated uniquely.")
            val_key = kv.get("KEY", "").strip()
            if not val_key or val_key == builder_host_pubkey.strip():
                raise RuntimeError("Validation VM SSH host key was not regenerated uniquely.")

            # Clean up validation VM & temporary builder VM (only verified VWS-owned resources)
            await self._cleanup_owned_vm_resources(
                db, vm_id=None, vmx_path_str=build.validation_vmx_path, label="validation-vm"
            )
            await self._cleanup_owned_vm_resources(
                db, vm_id=build.builder_vm_id, vmx_path_str=build.builder_vmx_path, label="builder-vm"
            )

            # Publish image to AVAILABLE ONLY after every validation check passes
            image_svc.transition_state(
                img_resp.id,
                MachineImageStateUpdateRequest(
                    status=ImageStatus.AVAILABLE,
                    validation_status=ImageValidationStatus.PASSED,
                    physical_disk_size=cap_info["physical_size_bytes"],
                    checksum_sha256=sha256,
                ),
                user_id=user_id,
                client_ip=client_ip,
            )

            self._update_build(
                db,
                build,
                status=ImageBuildStatus.COMPLETED,
                phase_detail=f"Image '{req.name}:{req.image_version}' validated and published as AVAILABLE.",
                completed=True,
            )
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.SUCCESS,
                execution_time_ms=elapsed_ms,
            )
        except asyncio.CancelledError:
            if build:
                await self._mark_image_failed_safe(db, image_svc, build.image_id)
                cleanup_errs = [
                    err
                    for err in (
                        await self._cleanup_owned_vm_resources(
                            db, vm_id=None, vmx_path_str=build.validation_vmx_path, label="validation-vm"
                        ),
                        await self._cleanup_owned_vm_resources(
                            db, vm_id=build.builder_vm_id, vmx_path_str=build.builder_vmx_path, label="builder-vm"
                        ),
                    )
                    if err
                ]
                err_msg = "Cancelled by administrator or server shutdown."
                if cleanup_errs:
                    err_msg += f" Cleanup errors: {'; '.join(cleanup_errs)}"
                self._update_build(
                    db,
                    build,
                    status=ImageBuildStatus.CANCELLED,
                    phase_detail="Image build cancelled",
                    error_message=err_msg,
                    completed=True,
                )
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=(time.perf_counter() - t_start) * 1000.0,
                error_message="Cancelled",
            )
            raise
        except Exception as exc:
            logger.error("[image-builder] Build ID=%d failed: %s", build_id, exc)
            err_msg = str(exc)
            if build:
                await self._mark_image_failed_safe(db, image_svc, build.image_id)
                cleanup_errs = [
                    err
                    for err in (
                        await self._cleanup_owned_vm_resources(
                            db, vm_id=None, vmx_path_str=build.validation_vmx_path, label="validation-vm"
                        ),
                        await self._cleanup_owned_vm_resources(
                            db, vm_id=build.builder_vm_id, vmx_path_str=build.builder_vmx_path, label="builder-vm"
                        ),
                    )
                    if err
                ]
                if cleanup_errs:
                    err_msg = f"{err_msg}; Cleanup errors: {'; '.join(cleanup_errs)}"
                self._update_build(
                    db,
                    build,
                    status=ImageBuildStatus.FAILED,
                    phase_detail="Image build failed",
                    error_message=err_msg,
                    completed=True,
                )
            AuditRepository.update_entry(
                db=db,
                entry_id=audit_entry.id,
                status=AuditStatus.FAILED,
                execution_time_ms=(time.perf_counter() - t_start) * 1000.0,
                error_message=err_msg,
            )
        finally:
            db.close()

    async def _mark_image_failed_safe(
        self, db: Session, image_svc: ImageService, image_id: Optional[int]
    ) -> None:
        if image_id is None:
            return
        try:
            rec = db.query(MachineImageRecord).filter_by(id=image_id).first()
            if rec and rec.status not in (ImageStatus.AVAILABLE.value, ImageStatus.FAILED.value, ImageStatus.DELETING.value):
                image_svc.transition_state(
                    image_id,
                    MachineImageStateUpdateRequest(
                        status=ImageStatus.FAILED,
                        validation_status=ImageValidationStatus.FAILED,
                    ),
                )
        except Exception as exc:
            logger.warning("[image-builder] Could not mark image %s FAILED: %s", image_id, exc)
