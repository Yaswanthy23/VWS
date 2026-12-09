"""
Ubuntu Server 24.04.4 Autoinstall Configuration Generator (P5 Stage 2).

Generates validated NoCloud `user-data` and `meta-data` YAML payloads
and POSIX SHA-512 crypt ($6$) password hashes without storing or logging
plaintext credentials.
"""

from dataclasses import dataclass
import hashlib
import re
import secrets
import uuid
from typing import Any, Dict, List, Optional
import yaml

from app.core.exceptions import ValidationError
from app.core.logging import logger

_CRYPT_B64_CHARS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_RESERVED_USERNAMES = frozenset({
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "nobody",
    "sshd",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "_apt",
})

_SHA512_PERMUTATION = (
    (0, 21, 42),
    (22, 43, 1),
    (44, 2, 23),
    (3, 24, 45),
    (25, 46, 4),
    (47, 5, 26),
    (6, 27, 48),
    (28, 49, 7),
    (50, 8, 29),
    (9, 30, 51),
    (31, 52, 10),
    (53, 11, 32),
    (12, 33, 54),
    (34, 55, 13),
    (56, 14, 35),
    (15, 36, 57),
    (37, 58, 16),
    (59, 17, 38),
    (18, 39, 60),
    (40, 61, 19),
    (62, 20, 41),
)


class AutoinstallConfigError(ValidationError):
    """Raised when Autoinstall input parameters fail validation."""


def _b64_from_24bit(b2: int, b1: int, b0: int, n: int) -> str:
    w = (b2 << 16) | (b1 << 8) | b0
    out: List[str] = []
    for _ in range(n):
        out.append(_CRYPT_B64_CHARS[w & 0x3F])
        w >>= 6
    return "".join(out)


def generate_sha512_crypt_hash(
    password: str,
    salt: Optional[str] = None,
    rounds: int = 5000,
) -> str:
    """
    Generates a POSIX-compatible SHA-512 crypt ($6$) password hash
    (Ulrich Drepper SHA-crypt specification) for Ubuntu Autoinstall.
    """
    if not isinstance(password, str) or not password:
        raise AutoinstallConfigError("Guest password cannot be empty.")
    if "\x00" in password:
        raise AutoinstallConfigError("Guest password contains forbidden null byte.")

    if salt is None:
        salt_str = "".join(secrets.choice(_CRYPT_B64_CHARS) for _ in range(16))
    else:
        if not isinstance(salt, str) or not salt:
            raise AutoinstallConfigError("Crypt salt cannot be empty.")
        if any(c not in _CRYPT_B64_CHARS for c in salt):
            raise AutoinstallConfigError("Crypt salt contains invalid characters.")
        salt_str = salt[:16]

    rounds_clamped = max(1000, min(999_999_999, int(rounds)))
    key_bytes = password.encode("utf-8")
    salt_bytes = salt_str.encode("ascii")
    key_len = len(key_bytes)
    salt_len = len(salt_bytes)

    # Digest B
    b_ctx = hashlib.sha512()
    b_ctx.update(key_bytes)
    b_ctx.update(salt_bytes)
    b_ctx.update(key_bytes)
    b_digest = b_ctx.digest()

    # Digest A
    a_ctx = hashlib.sha512()
    a_ctx.update(key_bytes)
    a_ctx.update(salt_bytes)

    cnt = key_len
    while cnt > 64:
        a_ctx.update(b_digest)
        cnt -= 64
    a_ctx.update(b_digest[:cnt])

    cnt = key_len
    while cnt > 0:
        if cnt & 1:
            a_ctx.update(b_digest)
        else:
            a_ctx.update(key_bytes)
        cnt >>= 1
    alt_result = a_ctx.digest()

    # Digest DP (p_bytes)
    dp_ctx = hashlib.sha512()
    for _ in range(key_len):
        dp_ctx.update(key_bytes)
    dp_digest = dp_ctx.digest()
    p_bytes = (dp_digest * ((key_len // 64) + 1))[:key_len]

    # Digest DS (s_bytes)
    ds_ctx = hashlib.sha512()
    for _ in range(16 + alt_result[0]):
        ds_ctx.update(salt_bytes)
    ds_digest = ds_ctx.digest()
    s_bytes = (ds_digest * ((salt_len // 64) + 1))[:salt_len]

    # Rounds
    for r in range(rounds_clamped):
        c_ctx = hashlib.sha512()
        if r & 1:
            c_ctx.update(p_bytes)
        else:
            c_ctx.update(alt_result)
        if r % 3:
            c_ctx.update(s_bytes)
        if r % 7:
            c_ctx.update(p_bytes)
        if r & 1:
            c_ctx.update(alt_result)
        else:
            c_ctx.update(p_bytes)
        alt_result = c_ctx.digest()

    encoded = "".join(
        _b64_from_24bit(alt_result[i0], alt_result[i1], alt_result[i2], 4)
        for i0, i1, i2 in _SHA512_PERMUTATION
    ) + _b64_from_24bit(0, 0, alt_result[63], 2)

    if rounds_clamped == 5000:
        return f"$6${salt_str}${encoded}"
    return f"$6$rounds={rounds_clamped}${salt_str}${encoded}"


@dataclass(frozen=True)
class AutoinstallInput:
    """Validated input parameters for Ubuntu 24.04.4 Autoinstall generation."""

    vm_id: int
    real_name: str
    hostname: str
    username: str
    password: str
    locale: str = "en_US.UTF-8"
    keyboard_layout: str = "us"
    keyboard_variant: str = ""
    refresh_installer: bool = False
    install_ssh_server: bool = True
    allow_ssh_password: bool = True
    install_open_vm_tools_on_first_boot: bool = True

    def __repr__(self) -> str:
        return (
            f"AutoinstallInput(vm_id={self.vm_id}, hostname={self.hostname!r}, "
            f"username={self.username!r}, password='***')"
        )


@dataclass(frozen=True)
class AutoinstallBundle:
    """Generated NoCloud Autoinstall artifacts ready for seed ISO packaging."""

    vm_id: int
    instance_id: str
    hostname: str
    user_data: str
    meta_data: str

    def __repr__(self) -> str:
        return (
            f"AutoinstallBundle(vm_id={self.vm_id}, instance_id={self.instance_id!r}, "
            f"hostname={self.hostname!r})"
        )


def validate_hostname(hostname: str) -> str:
    """Validates an RFC 1123 single-label Linux hostname."""
    if not isinstance(hostname, str):
        raise AutoinstallConfigError("Hostname must be a string.")
    cleaned = hostname.strip().lower()
    if not cleaned or len(cleaned) > 63:
        raise AutoinstallConfigError("Hostname must be between 1 and 63 characters.")
    if not _HOSTNAME_RE.match(cleaned):
        raise AutoinstallConfigError(
            "Invalid hostname. Use lowercase letters, digits, and internal hyphens only."
        )
    return cleaned


def validate_username(username: str) -> str:
    """Validates a POSIX-compliant non-reserved Linux username."""
    if not isinstance(username, str):
        raise AutoinstallConfigError("Username must be a string.")
    cleaned = username.strip()
    if not cleaned or len(cleaned) > 32:
        raise AutoinstallConfigError("Username must be between 1 and 32 characters.")
    if not _USERNAME_RE.match(cleaned):
        raise AutoinstallConfigError(
            "Invalid username. Start with a lowercase letter or underscore, followed by "
            "lowercase letters, digits, underscores, or hyphens."
        )
    if cleaned in _RESERVED_USERNAMES:
        raise AutoinstallConfigError(f"Username '{cleaned}' is reserved and cannot be used.")
    return cleaned


def validate_real_name(real_name: str) -> str:
    """Validates user full name for GECOS / Subiquity identity."""
    if not isinstance(real_name, str):
        raise AutoinstallConfigError("Real name must be a string.")
    cleaned = real_name.strip()
    if not cleaned or len(cleaned) > 64:
        raise AutoinstallConfigError("Real name must be between 1 and 64 characters.")
    if any(ord(ch) < 32 or ch in (":", "\r", "\n", "\x00") for ch in cleaned):
        raise AutoinstallConfigError("Real name contains forbidden control or colon characters.")
    return cleaned


class AutoinstallConfigService:
    """Builds Ubuntu Server 24.04.4 Subiquity Autoinstall user-data and meta-data."""

    @staticmethod
    def validate_input(config: AutoinstallInput) -> AutoinstallInput:
        if not isinstance(config.vm_id, int) or config.vm_id < 1:
            raise AutoinstallConfigError("VM ID must be a positive integer.")
        clean_hostname = validate_hostname(config.hostname)
        clean_username = validate_username(config.username)
        clean_real_name = validate_real_name(config.real_name)

        if not isinstance(config.password, str) or not config.password:
            raise AutoinstallConfigError("Guest password cannot be empty.")
        if len(config.password) > 128:
            raise AutoinstallConfigError("Guest password exceeds 128 characters.")
        if "\x00" in config.password:
            raise AutoinstallConfigError("Guest password contains forbidden null byte.")

        if config.locale != "en_US.UTF-8":
            raise AutoinstallConfigError(f"Unsupported locale '{config.locale}'. Expected 'en_US.UTF-8'.")
        if config.keyboard_layout != "us":
            raise AutoinstallConfigError(
                f"Unsupported keyboard layout '{config.keyboard_layout}'. Expected 'us'."
            )

        return AutoinstallInput(
            vm_id=config.vm_id,
            real_name=clean_real_name,
            hostname=clean_hostname,
            username=clean_username,
            password=config.password,
            locale=config.locale,
            keyboard_layout=config.keyboard_layout,
            keyboard_variant=config.keyboard_variant,
            refresh_installer=config.refresh_installer,
            install_ssh_server=config.install_ssh_server,
            allow_ssh_password=config.allow_ssh_password,
            install_open_vm_tools_on_first_boot=config.install_open_vm_tools_on_first_boot,
        )

    def _build_late_commands(self, validated: AutoinstallInput) -> List[str]:
        """
        Builds offline-safe curtin late-commands:
        1. Writes /target/etc/netplan/50-cloud-init.yaml so bridged/NAT DHCP
           is active on first boot despite offline installation.
        2. Ensures ssh.service is enabled in the target system.
        3. Schedules open-vm-tools installation on first online boot (since
           open-vm-tools is not included in the offline Ubuntu 24.04.4 ISO pool).
        """
        commands: List[str] = [
            (
                "cat <<'EOF' > /target/etc/netplan/99-vws-dhcp.yaml\n"
                "network:\n"
                "  version: 2\n"
                "  ethernets:\n"
                "    all-en:\n"
                "      match:\n"
                "        name: \"en*\"\n"
                "      dhcp4: true\n"
                "      dhcp-identifier: mac\n"
                "EOF\n"
                "chmod 600 /target/etc/netplan/99-vws-dhcp.yaml"
            ),
            "curtin in-target --target=/target -- systemctl enable ssh",
            (
                "mkdir -p /target/etc/ssh/sshd_config.d && "
                "echo 'PasswordAuthentication yes' > /target/etc/ssh/sshd_config.d/60-vws-pwauth.conf && "
                "chmod 644 /target/etc/ssh/sshd_config.d/60-vws-pwauth.conf"
            ),
        ]

        if validated.install_open_vm_tools_on_first_boot:
            commands.extend([
                (
                    "cat <<'EOF' > /target/etc/systemd/system/vws-open-vm-tools.service\n"
                    "[Unit]\n"
                    "Description=VWS First-Boot open-vm-tools Installer\n"
                    "After=network-online.target\n"
                    "Wants=network-online.target\n"
                    "ConditionPathExists=!/usr/bin/vmtoolsd\n"
                    "\n"
                    "[Service]\n"
                    "Type=oneshot\n"
                    "ExecStart=/bin/sh -c 'for i in 1 2 3 4 5; do apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y open-vm-tools && systemctl disable vws-open-vm-tools.service && exit 0; sleep 10; done; exit 1'\n"
                    "\n"
                    "[Install]\n"
                    "WantedBy=multi-user.target\n"
                    "EOF"
                ),
                "curtin in-target --target=/target -- systemctl enable vws-open-vm-tools.service",
            ])

        # Deterministic guest-side completion marker written only at end of late-commands
        commands.append(
            "mkdir -p /target/var/lib && "
            "echo 'VWS_AUTOINSTALL_COMPLETE' > /target/var/lib/vws-autoinstall-complete && "
            "chmod 644 /target/var/lib/vws-autoinstall-complete"
        )

        return commands

    def generate_user_data(self, config: AutoinstallInput) -> str:
        """Generates Ubuntu Server 24.04.4 `#cloud-config` Autoinstall YAML."""
        validated = self.validate_input(config)
        password_hash = generate_sha512_crypt_hash(validated.password)

        payload: Dict[str, Any] = {
            "autoinstall": {
                "version": 1,
                "locale": validated.locale,
                "keyboard": {
                    "layout": validated.keyboard_layout,
                    "variant": validated.keyboard_variant,
                },
                "refresh-installer": {
                    "update": validated.refresh_installer,
                },
                "network": {
                    "version": 2,
                    "ethernets": {
                        "all-en": {
                            "match": {"name": "en*"},
                            "dhcp4": True,
                            "dhcp-identifier": "mac",
                        }
                    },
                },
                "proxy": "",
                "apt": {
                    "primary": [
                        {
                            "arches": ["default"],
                            "uri": "http://archive.ubuntu.com/ubuntu",
                        }
                    ],
                    "fallback": "offline-install",
                },
                "storage": {
                    "layout": {
                        "name": "lvm",
                        "sizing-policy": "all",
                    }
                },
                "identity": {
                    "realname": validated.real_name,
                    "hostname": validated.hostname,
                    "username": validated.username,
                    "password": password_hash,
                },
                "ssh": {
                    "install-server": validated.install_ssh_server,
                    "allow-pw": validated.allow_ssh_password,
                },
                "late-commands": self._build_late_commands(validated),
                "shutdown": "poweroff",
            }
        }

        yaml_body = yaml.safe_dump(
            payload,
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=False,
        )
        return "#cloud-config\n" + yaml_body

    def generate_meta_data(
        self,
        config: AutoinstallInput,
        instance_id: Optional[str] = None,
    ) -> tuple[str, str]:
        """Generates NoCloud `meta-data` YAML and returns `(meta_data_yaml, instance_id)`."""
        validated = self.validate_input(config)
        resolved_id = instance_id or f"vws-vm-{validated.vm_id}-{uuid.uuid4().hex[:8]}"
        meta_payload = {
            "instance-id": resolved_id,
            "local-hostname": validated.hostname,
        }
        meta_yaml = yaml.safe_dump(
            meta_payload,
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=False,
        )
        return meta_yaml, resolved_id

    def generate_bundle(
        self,
        config: AutoinstallInput,
        instance_id: Optional[str] = None,
    ) -> AutoinstallBundle:
        """Generates both `user-data` and `meta-data` for a single VM installation."""
        validated = self.validate_input(config)
        user_data = self.generate_user_data(validated)
        meta_data, resolved_id = self.generate_meta_data(validated, instance_id=instance_id)
        logger.info(
            "Generated Ubuntu Autoinstall bundle for VM ID %d (hostname=%s, instance_id=%s)",
            validated.vm_id,
            validated.hostname,
            resolved_id,
        )
        return AutoinstallBundle(
            vm_id=validated.vm_id,
            instance_id=resolved_id,
            hostname=validated.hostname,
            user_data=user_data,
            meta_data=meta_data,
        )
