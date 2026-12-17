"""
P7.1 — Path & Configuration Portability Hardening Tests.
"""

import os
import sqlite3
from pathlib import Path

from fastapi.middleware.cors import CORSMiddleware

from app.core.config import Settings, _BACKEND_ROOT, resolve_database_url, settings
from app.core.ssh_security import get_known_hosts_file_path
from app.main import app
from app.services.installation_orchestrator import _lookup_ip_from_vmware_dhcp_leases


def test_database_url_independent_of_cwd_and_preserves_existing_db(tmp_path, monkeypatch):
    fake_backend = tmp_path / "backend"
    data_dir = fake_backend / "data"
    data_dir.mkdir(parents=True)
    db_file = data_dir / "mini_cloud.db"

    # Seed existing SQLite DB
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE sentinel (val TEXT)")
    conn.execute("INSERT INTO sentinel VALUES ('preserved')")
    conn.commit()
    conn.close()

    other_cwd = tmp_path / "elsewhere"
    other_cwd.mkdir()

    for cwd in (fake_backend, tmp_path, other_cwd):
        monkeypatch.chdir(cwd)
        resolved_url = resolve_database_url(
            "sqlite:///./data/mini_cloud.db",
            app_data_dir=data_dir,
            backend_root=fake_backend,
        )
        assert resolved_url == f"sqlite:///{db_file.resolve().as_posix()}"

    # Ensure no second DB was created in other_cwd
    assert not (other_cwd / "data" / "mini_cloud.db").exists()
    conn_check = sqlite3.connect(db_file)
    assert conn_check.execute("SELECT val FROM sentinel").fetchone() == ("preserved",)
    conn_check.close()


def test_known_hosts_independent_of_cwd_and_preserves_existing_file(tmp_path, monkeypatch):
    data_dir = tmp_path / "app_data"
    ssh_dir = data_dir / "ssh"
    ssh_dir.mkdir(parents=True)
    kh_file = ssh_dir / "known_hosts"
    kh_file.write_text("192.168.233.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMock\n", encoding="utf-8")

    monkeypatch.setattr(settings, "APP_DATA_DIR", data_dir)
    monkeypatch.setattr(settings, "SSH_KNOWN_HOSTS_FILE", Path("data/ssh/known_hosts"))

    other_cwd = tmp_path / "repo_root"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    resolved = get_known_hosts_file_path()
    assert resolved == kh_file.resolve()
    assert "192.168.233.10 ssh-ed25519" in resolved.read_text(encoding="utf-8")
    assert not (other_cwd / "data").exists()


def test_vmware_dhcp_lease_uses_programdata_and_handles_missing_file(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "name", "nt")

    # Missing file -> returns None gracefully
    missing_pd = tmp_path / "MissingProgramData"
    monkeypatch.setenv("ProgramData", str(missing_pd))
    assert _lookup_ip_from_vmware_dhcp_leases("00:0c:29:11:22:33") is None

    # Custom ProgramData location -> matches MAC accurately
    custom_pd = tmp_path / "CustomProgramData"
    vmware_dir = custom_pd / "VMware"
    vmware_dir.mkdir(parents=True)
    lease_file = vmware_dir / "vmnetdhcp.leases"
    lease_file.write_text(
        """
lease 192.168.233.140 {
  starts 2 2026/12/15 05:00:00;
  ends 2 2099/12/15 05:30:00;
  hardware ethernet 00:0c:29:aa:bb:cc;
}
""",
        encoding="utf-8",
    )
    monkeypatch.setenv("ProgramData", str(custom_pd))
    assert _lookup_ip_from_vmware_dhcp_leases("00:0c:29:aa:bb:cc") == "192.168.233.140"


def test_cors_defaults_exclude_dev_ips_and_no_wildcard_regex():
    fresh = Settings(_env_file=None)
    assert fresh.APP_DATA_DIR == (_BACKEND_ROOT / "data").resolve()
    assert "http://192.168.232.1:3000" not in fresh.ALLOWED_ORIGINS
    assert "http://192.168.1.59:3000" not in fresh.ALLOWED_ORIGINS
    assert "http://localhost:3000" in fresh.ALLOWED_ORIGINS
    assert "*" not in fresh.ALLOWED_ORIGINS

    # Comma-separated & JSON parsing
    parsed = Settings(_env_file=None, ALLOWED_ORIGINS="https://vws.example.com/, https://admin.example.com")
    assert parsed.ALLOWED_ORIGINS == ["https://vws.example.com", "https://admin.example.com"]

    # CORSMiddleware must not use wildcard allow_origin_regex with credentials
    cors_mw = [m for m in app.user_middleware if m.cls is CORSMiddleware]
    assert len(cors_mw) == 1
    assert "allow_origin_regex" not in cors_mw[0].kwargs
    assert cors_mw[0].kwargs.get("allow_origins") == settings.ALLOWED_ORIGINS
