"""
Unit tests for VMware tool discovery (detector.py) (Stage P1).
"""

from pathlib import Path
from unittest.mock import patch
import pytest

from app.core.exceptions import HypervisorNotFoundError
from app.drivers.detector import locate_vmrun, locate_vdiskmanager


class TestToolLocator:
    def test_locate_vmrun_valid_custom_path(self, tmp_path):
        dummy_bin = tmp_path / "vmrun.exe"
        dummy_bin.touch()
        with patch("os.access", return_value=True):
            resolved = locate_vmrun(str(dummy_bin))
            assert resolved == dummy_bin.resolve()

    def test_locate_vmrun_invalid_custom_path_raises(self, tmp_path):
        nonexistent = tmp_path / "nonexistent_vmrun.exe"
        with pytest.raises(HypervisorNotFoundError, match="Configured vmrun path is invalid"):
            locate_vmrun(str(nonexistent))

    def test_locate_vdiskmanager_valid_custom_path(self, tmp_path):
        dummy_bin = tmp_path / "vmware-vdiskmanager.exe"
        dummy_bin.touch()
        with patch("os.access", return_value=True):
            resolved = locate_vdiskmanager(str(dummy_bin))
            assert resolved == dummy_bin.resolve()

    def test_locate_vdiskmanager_invalid_custom_path_raises(self, tmp_path):
        nonexistent = tmp_path / "nonexistent_vdiskmanager.exe"
        with pytest.raises(HypervisorNotFoundError, match="Configured vmware-vdiskmanager path is invalid"):
            locate_vdiskmanager(str(nonexistent))

    def test_locate_vdiskmanager_sibling_discovery_alongside_vmrun(self, tmp_path):
        dummy_vmrun = tmp_path / "vmrun.exe"
        dummy_vmrun.touch()
        dummy_vdisk = tmp_path / "vmware-vdiskmanager.exe"
        dummy_vdisk.touch()

        with patch("app.drivers.detector.locate_vmrun", return_value=dummy_vmrun):
            with patch("os.access", return_value=True):
                resolved = locate_vdiskmanager()
                assert resolved == dummy_vdisk.resolve()

    def test_locate_vdiskmanager_via_system_path(self, tmp_path):
        dummy_bin = tmp_path / "vmware-vdiskmanager.exe"
        dummy_bin.touch()

        with patch("app.drivers.detector.locate_vmrun", side_effect=HypervisorNotFoundError("No vmrun")):
            with patch("shutil.which", return_value=str(dummy_bin)):
                resolved = locate_vdiskmanager()
                assert resolved == dummy_bin.resolve()

    def test_locate_vdiskmanager_missing_everywhere_raises(self):
        with patch("app.drivers.detector.locate_vmrun", side_effect=HypervisorNotFoundError("No vmrun")):
            with patch("shutil.which", return_value=None):
                with patch("pathlib.Path.is_file", return_value=False):
                    with pytest.raises(HypervisorNotFoundError, match="vmware-vdiskmanager executable could not be found"):
                        locate_vdiskmanager()
