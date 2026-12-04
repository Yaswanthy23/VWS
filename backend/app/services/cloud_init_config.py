"""
P6.3 — Standard NoCloud Cloud-Init Configuration Generator.

Generates runtime `#cloud-config` user-data and meta-data payloads for
cloned / machine-image-based VMs (distinct from Ubuntu Subiquity Autoinstall).
Reuses input validators and SHA-512 crypt hashing from AutoinstallConfigService
and outputs an AutoinstallBundle compatible with SeedISOBuilder.
"""

from dataclasses import dataclass
import uuid
from typing import Any, Dict, List, Optional
import yaml

from app.core.exceptions import ValidationError
from app.services.autoinstall_config import (
    AutoinstallBundle,
    generate_sha512_crypt_hash,
    validate_hostname,
    validate_real_name,
    validate_username,
)


@dataclass(frozen=True)
class CloudInitInput:
    """Validated input for NoCloud runtime cloud-init customization."""

    vm_id: int
    hostname: str
    username: str
    real_name: str = "Ubuntu User"
    password: Optional[str] = None
    ssh_authorized_keys: Optional[List[str]] = None
    allow_ssh_password: bool = True
    completion_marker_path: str = "/var/lib/vws-cloud-init-complete"


class CloudInitConfigService:
    """Builds standard NoCloud `#cloud-config` user-data and meta-data."""

    @staticmethod
    def validate_input(config: CloudInitInput) -> CloudInitInput:
        if not isinstance(config.vm_id, int) or config.vm_id < 1:
            raise ValidationError("VM ID must be a positive integer.")

        clean_hostname = validate_hostname(config.hostname)
        clean_username = validate_username(config.username)
        clean_real_name = validate_real_name(config.real_name)

        clean_keys: List[str] = []
        if config.ssh_authorized_keys:
            for key in config.ssh_authorized_keys:
                k = (key or "").strip()
                if not k:
                    continue
                if "\r" in k or "\n" in k or "\x00" in k:
                    raise ValidationError("SSH public key contains forbidden newline or null characters.")
                clean_keys.append(k)

        if not config.password and not clean_keys:
            raise ValidationError(
                "Cloud-init configuration requires either a password or at least one SSH public key."
            )

        if config.password is not None:
            if not isinstance(config.password, str) or not config.password:
                raise ValidationError("Guest password cannot be empty.")
            if len(config.password) > 128:
                raise ValidationError("Guest password exceeds 128 characters.")
            if "\x00" in config.password:
                raise ValidationError("Guest password contains forbidden null byte.")

        marker = (config.completion_marker_path or "").strip()
        if not marker.startswith("/") or any(c in marker for c in (" ", ";", "&", "|", "\r", "\n", "\x00")):
            raise ValidationError("Invalid completion marker path.")

        return CloudInitInput(
            vm_id=config.vm_id,
            hostname=clean_hostname,
            username=clean_username,
            real_name=clean_real_name,
            password=config.password,
            ssh_authorized_keys=clean_keys or None,
            allow_ssh_password=config.allow_ssh_password,
            completion_marker_path=marker,
        )

    def generate_user_data(self, config: CloudInitInput) -> str:
        validated = self.validate_input(config)

        user_entry: Dict[str, Any] = {
            "name": validated.username,
            "gecos": validated.real_name,
            "groups": ["sudo"],
            "shell": "/bin/bash",
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
        }
        if validated.password:
            user_entry["lock_passwd"] = False
            user_entry["passwd"] = generate_sha512_crypt_hash(validated.password)
        else:
            user_entry["lock_passwd"] = True

        if validated.ssh_authorized_keys:
            user_entry["ssh_authorized_keys"] = validated.ssh_authorized_keys

        runcmd: List[str] = [
            "if [ ! -s /etc/machine-id ]; then systemd-machine-id-setup; fi",
            "if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then DEBIAN_FRONTEND=noninteractive dpkg-reconfigure openssh-server || ssh-keygen -A; fi",
        ]

        if validated.allow_ssh_password and validated.password:
            runcmd.append(
                "mkdir -p /etc/ssh/sshd_config.d && "
                "printf 'PasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/60-vws-pwauth.conf && "
                "chmod 644 /etc/ssh/sshd_config.d/60-vws-pwauth.conf && "
                "(systemctl reload ssh || systemctl restart ssh || true)"
            )

        runcmd.append(
            f"mkdir -p /var/lib && printf 'VWS_CLOUD_INIT_COMPLETE\\n' > {validated.completion_marker_path} && "
            f"chmod 644 {validated.completion_marker_path}"
        )

        payload: Dict[str, Any] = {
            "hostname": validated.hostname,
            "fqdn": validated.hostname,
            "manage_etc_hosts": True,
            "ssh_pwauth": bool(validated.allow_ssh_password and validated.password),
            "ssh_deletekeys": True,
            "disable_root": True,
            "users": [user_entry],
            "runcmd": runcmd,
        }

        yaml_body = yaml.safe_dump(
            payload,
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=False,
        )
        return f"#cloud-config\n{yaml_body}"

    def generate_meta_data(self, config: CloudInitInput, instance_id: Optional[str] = None) -> str:
        validated = self.validate_input(config)
        clean_instance_id = (instance_id or "").strip() or f"vws-ci-{validated.vm_id}-{uuid.uuid4().hex[:12]}"
        payload = {
            "instance-id": clean_instance_id,
            "local-hostname": validated.hostname,
        }
        return yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)

    def generate_bundle(
        self,
        config: CloudInitInput,
        instance_id: Optional[str] = None,
    ) -> AutoinstallBundle:
        validated = self.validate_input(config)
        resolved_instance_id = (instance_id or "").strip() or f"vws-ci-{validated.vm_id}-{uuid.uuid4().hex[:12]}"
        return AutoinstallBundle(
            vm_id=validated.vm_id,
            user_data=self.generate_user_data(validated),
            meta_data=self.generate_meta_data(validated, instance_id=resolved_instance_id),
            instance_id=resolved_instance_id,
            hostname=validated.hostname,
        )
