import socket
import pytest
from app.core.ssh_security import (
    validate_ip_address,
    validate_hostname,
    resolve_and_validate_host,
    validate_ssh_port,
    get_known_hosts_file_path,
    SSHSecurityError,
)
from app.core.exceptions import ValidationError


def test_validate_ip_address_allowed_subnets():
    # Valid private VM subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    assert str(validate_ip_address("192.168.122.100")) == "192.168.122.100"
    assert str(validate_ip_address("10.0.2.15")) == "10.0.2.15"
    assert str(validate_ip_address("172.16.0.10")) == "172.16.0.10"


def test_validate_ip_address_rejects_loopback():
    # Backend must NOT be permitted to connect to its own loopback interface
    with pytest.raises(SSHSecurityError, match="Loopback address '127.0.0.1' is strictly prohibited"):
        validate_ip_address("127.0.0.1")

    with pytest.raises(SSHSecurityError, match="Loopback address '127.0.0.99' is strictly prohibited"):
        validate_ip_address("127.0.0.99")

    with pytest.raises(SSHSecurityError, match="Loopback address '::1' is strictly prohibited"):
        validate_ip_address("::1")


def test_validate_ip_address_rejects_link_local_and_multicast():
    # Link-local
    with pytest.raises(SSHSecurityError, match="Link-local address"):
        validate_ip_address("169.254.1.1")

    with pytest.raises(SSHSecurityError, match="Link-local address"):
        validate_ip_address("fe80::1")

    # Multicast
    with pytest.raises(SSHSecurityError, match="Multicast address"):
        validate_ip_address("224.0.0.1")

    with pytest.raises(SSHSecurityError, match="Multicast address"):
        validate_ip_address("ff02::1")


def test_validate_ip_address_rejects_unspecified_and_broadcast():
    # Unspecified
    with pytest.raises(SSHSecurityError, match="Unspecified address"):
        validate_ip_address("0.0.0.0")

    with pytest.raises(SSHSecurityError, match="Unspecified address"):
        validate_ip_address("::")

    # Broadcast / reserved
    with pytest.raises(SSHSecurityError, match="Reserved or broadcast address"):
        validate_ip_address("255.255.255.255")


def test_validate_ip_address_rejects_external_public_ips():
    with pytest.raises(SSHSecurityError, match="does not match any allowed VM network CIDR"):
        validate_ip_address("8.8.8.8")

    with pytest.raises(SSHSecurityError, match="does not match any allowed VM network CIDR"):
        validate_ip_address("1.1.1.1")


def test_validate_hostname_separate():
    # Rejection of localhost
    with pytest.raises(SSHSecurityError, match="Connecting to 'localhost' is strictly prohibited"):
        validate_hostname("localhost")

    with pytest.raises(SSHSecurityError, match="Connecting to 'localhost' is strictly prohibited"):
        validate_hostname("localhost.localdomain")

    # Safe local suffixes
    assert validate_hostname("ubuntu-vm.local") == "ubuntu-vm.local"
    assert validate_hostname("dev-server.internal") == "dev-server.internal"
    assert validate_hostname("node1.lan") == "node1.lan"
    assert validate_hostname("my-vm") == "my-vm"

    # Disallowed external domains
    with pytest.raises(SSHSecurityError, match="disallowed domain suffix"):
        validate_hostname("google.com")

    with pytest.raises(SSHSecurityError, match="disallowed domain suffix"):
        validate_hostname("attacker.org")

    # Malicious injection
    with pytest.raises(SSHSecurityError, match="Invalid hostname format"):
        validate_hostname("invalid;cat /etc/passwd")


def test_resolve_and_validate_host_dns_rebinding_protection(monkeypatch):
    # Scenario 1: Hostname resolves cleanly to valid private VM IP
    def mock_getaddrinfo_valid(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.10.25", 22))]

    monkeypatch.setattr(socket, "getaddrinfo", mock_getaddrinfo_valid)
    pinned_ip = resolve_and_validate_host("safe-vm.local")
    assert pinned_ip == "192.168.10.25"

    # Scenario 2: DNS rebinding attempt resolving to host loopback
    def mock_getaddrinfo_loopback(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 22))]

    monkeypatch.setattr(socket, "getaddrinfo", mock_getaddrinfo_loopback)
    with pytest.raises(SSHSecurityError, match="resolved to prohibited address '127.0.0.1'"):
        resolve_and_validate_host("rebind-attack.local")

    # Scenario 3: Multi-homed DNS rebinding returning one valid IP and one forbidden IP
    def mock_getaddrinfo_mixed(host, port, *args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.10.25", 22)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 22)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mock_getaddrinfo_mixed)
    with pytest.raises(SSHSecurityError, match="resolved to prohibited address '8.8.8.8'"):
        resolve_and_validate_host("mixed-dns.local")


def test_validate_ssh_port():
    assert validate_ssh_port(22) == 22
    assert validate_ssh_port(2222) == 2222
    assert validate_ssh_port(65535) == 65535

    with pytest.raises(ValidationError):
        validate_ssh_port(0)

    with pytest.raises(ValidationError):
        validate_ssh_port(-1)

    with pytest.raises(ValidationError):
        validate_ssh_port(70000)


def test_known_hosts_file_path():
    path = get_known_hosts_file_path()
    assert path.exists()
    assert path.name == "known_hosts"
