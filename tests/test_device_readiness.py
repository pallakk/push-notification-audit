"""Offline tests for managed identity and targeted repairs."""

import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from auditor.device import AuditError
from auditor.device_readiness import assess_device, repair_device, repair_plan
from auditor.provision_frida import verify_managed_identity


class DeviceReadinessTests(unittest.TestCase):
    def test_path_verification_rejects_same_name_external_emulator(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            avd = root / "tools/avds/Research.avd"
            avd.mkdir(parents=True)
            config = {"avd_name": "Research"}
            (avd / "audit-environment.json").write_text(json.dumps(config), encoding="utf-8")
            device = Mock()
            device.text.side_effect = ["Research\r\r\nOK", f"{root / 'external.avd'}\nOK"]
            with patch("auditor.provision_frida.ROOT", root):
                with self.assertRaisesRegex(AuditError, "AVD directory"):
                    verify_managed_identity(device, "Research")
                device.text.side_effect = ["Research\nOK", f"{avd}\r\r\nOK"]
                self.assertEqual(verify_managed_identity(device, "Research"), config)

    def test_offline_device_is_not_probed_further(self):
        device = Mock()
        device.text.return_value = "offline"
        self.assertIn("identity", assess_device(device, "Research"))
        device.shell.assert_not_called()

    def test_unsupported_image_blocks_other_repairs(self):
        self.assertEqual(repair_plan({"image": "unsupported", "frida_stopped": "stopped"}), [])

    @patch("auditor.device_readiness.provision")
    @patch("auditor.device_readiness.verify_managed_identity")
    @patch("auditor.device_readiness.device_run_lock", return_value=nullcontext())
    @patch("auditor.device_readiness.assess_device", side_effect=[{"frida_stopped": "stopped"}, {}])
    def test_stopped_frida_is_provisioned_once_and_rechecked(self, assess, lock, verify, provision):
        device = Mock(serial="emulator-5556")
        self.assertEqual(repair_device(device, "Research"), {})
        lock.assert_called_once()
        verify.assert_called_once_with(device, "Research")
        provision.assert_called_once_with(device, "Research")
        self.assertEqual(assess.call_count, 2)
