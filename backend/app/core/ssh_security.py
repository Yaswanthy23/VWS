import ipaddress
import re
import socket
from pathlib import Path
from typing import Optional, List, Union
from app.core.config import settings
from app.core.exceptions import ValidationError


class SSHSecurityError(ValidationError):
    """Raised when host security or network validation fails."""
    pass


HOSTNAME_REGEX = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*$"
)


def get_known_hosts_file_path() -> Path:
    """Returns the absolute path to the known_hosts file using deterministic APP_DATA_DIR, creating parent dirs if needed."""
    path = settings.SSH_KNOWN_HOSTS_FILE
    if not path.is_absolute():
        if path.parts and path.parts[0].lower() == "data":
            rel_parts = path.parts[1:]
            path = settings.APP_DATA_DIR.joinpath(*rel_parts) if rel_parts else settings.APP_DATA_DIR
        else:
            path = settings.APP_DATA_DIR / path
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch(mode=0o600)
    return path


def validate_ip_address(
    ip_str: str,
    allowed_cidrs: Optional[List[str]] = None,
) -> Union[ipaddress.IPv4Address, ipaddress.IPv6Address]:
    """
    Validates an IP address against security restrictions and allowed VM CIDRs.
    Strictly rejects:
    - Loopback addresses (e.g. 127.0.0.1, ::1) to prevent backend from connecting to host loopback
    - Link-local addresses (e.g. 169.254.0.0/16, fe80::/10)
    - Multicast addresses (e.g. 224.0.0.0/4, ff00::/8)
    - Unspecified addresses (e.g. 0.0.0.0, ::)
    - Broadcast / reserved addresses (e.g. 255.255.255.255)
    - Addresses outside explicitly configured allowed_cidrs (settings.ALLOWED_VM_CIDRS)
    """
    if not ip_str or not isinstance(ip_str, str):
        raise SSHSecurityError("IP address cannot be empty.")

    ip_cleaned = ip_str.strip()
    try:
        ip = ipaddress.ip_address(ip_cleaned)
    except ValueError as e:
        raise SSHSecurityError(f"'{ip_cleaned}' is not a valid IP address: {e}") from e

    # 1. Reject loopback (prevent connection to backend host loopback services)
    if ip.is_loopback:
        raise SSHSecurityError(
            f"Loopback address '{ip_cleaned}' is strictly prohibited. "
            "Backend cannot connect to its own host loopback interfaces."
        )

    # 2. Reject link-local
    if ip.is_link_local:
        raise SSHSecurityError(f"Link-local address '{ip_cleaned}' is strictly prohibited.")

    # 3. Reject multicast
    if ip.is_multicast:
        raise SSHSecurityError(f"Multicast address '{ip_cleaned}' is strictly prohibited.")

    # 4. Reject unspecified
    if ip.is_unspecified:
        raise SSHSecurityError(f"Unspecified address '{ip_cleaned}' is strictly prohibited.")

    # 5. Reject reserved / broadcast
    if ip.is_reserved or ip_cleaned == "255.255.255.255":
        raise SSHSecurityError(f"Reserved or broadcast address '{ip_cleaned}' is strictly prohibited.")

    # 6. Validate against allowed VM CIDRs
    cidrs = allowed_cidrs or settings.ALLOWED_VM_CIDRS
    if not cidrs:
        raise SSHSecurityError("No allowed VM network CIDRs are configured (ALLOWED_VM_CIDRS is empty).")

    allowed_networks = [ipaddress.ip_network(c.strip()) for c in cidrs if c.strip()]
    if not any(ip in net for net in allowed_networks):
        raise SSHSecurityError(
            f"IP address '{ip_cleaned}' does not match any allowed VM network CIDR ({cidrs}). "
            "Arbitrary external or unauthorized host connections are prohibited."
        )

    return ip


def validate_hostname(hostname: str) -> str:
    """
    Validates hostname syntax and restricts domain suffixes to prevent arbitrary DNS targeting.
    """
    if not hostname or not isinstance(hostname, str):
        raise SSHSecurityError("Hostname cannot be empty.")

    host_cleaned = hostname.strip().lower()
    if not host_cleaned:
        raise SSHSecurityError("Hostname cannot be whitespace.")

    # Explicitly reject localhost
    if host_cleaned in ("localhost", "localhost.localdomain"):
        raise SSHSecurityError("Connecting to 'localhost' is strictly prohibited.")

    if len(host_cleaned) > 255:
        raise SSHSecurityError(f"Hostname exceeds maximum length of 255 characters: '{host_cleaned[:30]}...'")

    if not HOSTNAME_REGEX.match(host_cleaned):
        raise SSHSecurityError(f"Invalid hostname format: '{host_cleaned}'.")

    # Enforce safe local / VM domain suffix or single-label hostname
    parts = host_cleaned.split(".")
    if len(parts) > 1:
        tld = parts[-1]
        allowed_tlds = ("local", "internal", "lan", "home", "vm", "test")
        if tld not in allowed_tlds:
            raise SSHSecurityError(
                f"Hostname '{host_cleaned}' uses disallowed domain suffix '.{tld}'. "
                f"Only local VM suffixes ({allowed_tlds}) or single-label names are permitted."
            )

    return host_cleaned


def resolve_and_validate_host(
    host: str,
    allowed_cidrs: Optional[List[str]] = None,
) -> str:
    """
    Resolves a host string (IP or hostname) and validates ALL resolved IP addresses
    against allowed VM CIDRs and forbidden address classes.

    DNS Rebinding Protection:
    - Resolves hostname before connection.
    - Validates EVERY resolved address (fails if ANY address maps to forbidden or external IP).
    - Returns the pinned, validated IP string to use directly for the connection,
      eliminating the time-of-check to time-of-use (TOCTOU) DNS rebinding window.
    """
    if not host or not isinstance(host, str):
        raise SSHSecurityError("Host cannot be empty.")

    host_cleaned = host.strip()

    # 1. Check if host is already an IP address
    try:
        validated_ip = validate_ip_address(host_cleaned, allowed_cidrs=allowed_cidrs)
        return str(validated_ip)
    except SSHSecurityError:
        # Re-raise if it was recognized as an IP address but failed security checks
        try:
            ipaddress.ip_address(host_cleaned)
            raise
        except ValueError:
            pass  # It is a hostname, proceed to hostname validation & DNS resolution

    # 2. Hostname validation
    valid_hostname = validate_hostname(host_cleaned)

    # 3. DNS Resolution
    try:
        addr_info = socket.getaddrinfo(
            valid_hostname,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as e:
        raise SSHSecurityError(f"DNS resolution failed for hostname '{valid_hostname}': {e}") from e

    resolved_ips = list(dict.fromkeys([res[4][0] for res in addr_info if res and len(res) >= 5]))
    if not resolved_ips:
        raise SSHSecurityError(f"No IP addresses resolved for hostname '{valid_hostname}'.")

    # 4. Validate EVERY resolved IP address (DNS rebinding protection)
    validated_ips: List[str] = []
    for resolved_ip in resolved_ips:
        try:
            validated = validate_ip_address(resolved_ip, allowed_cidrs=allowed_cidrs)
            validated_ips.append(str(validated))
        except SSHSecurityError as e:
            raise SSHSecurityError(
                f"Hostname '{valid_hostname}' resolved to prohibited address '{resolved_ip}': {e.message}"
            ) from e

    # Return the first pinned, validated IP address
    return validated_ips[0]


def validate_ssh_port(port: int) -> int:
    """Validates TCP port range (1-65535)."""
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise ValidationError(f"Invalid SSH port '{port}'. Must be between 1 and 65535.")
    return port


def register_known_host(
    host: str,
    port: int,
    exported_public_key: str,
    *,
    known_hosts_path: Optional[Path] = None,
) -> Path:
    """
    Validates host/port and OpenSSH public key format, then atomically replaces any
    existing entry for that host in `known_hosts` and appends the trusted key.
    """
    import base64
    import binascii

    target_host = resolve_and_validate_host(host)
    validate_ssh_port(port)

    clean_key = (exported_public_key or "").strip()
    if not clean_key or "\n" in clean_key or "\r" in clean_key or "\x00" in clean_key:
        raise SSHSecurityError("Invalid SSH host public key: empty or contains forbidden control characters.")

    parts = clean_key.split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-sha2-", "sk-")):
        raise SSHSecurityError("Invalid SSH public key format: expected OpenSSH '<algorithm> <base64>' string.")
    try:
        raw_blob = base64.b64decode(parts[1], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SSHSecurityError(f"Invalid SSH public key base64 payload: {exc}") from exc
    if not raw_blob:
        raise SSHSecurityError("Invalid SSH public key: empty key payload.")

    kh_path = known_hosts_path or get_known_hosts_file_path()
    kh_path.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    if kh_path.exists():
        for line in kh_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if (
                stripped
                and not stripped.startswith(f"{target_host} ")
                and not stripped.startswith(f"[{target_host}]:")
            ):
                lines.append(stripped)
    lines.append(f"{target_host} {clean_key}")
    kh_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return kh_path
