"""Mocked checks for explicitly selected, already-rooted USB devices."""

import unittest
from unittest.mock import patch

from auditor.device import AuditError
from auditor.physical_device import PhysicalDevice


SERIAL = "USB123"


class PhysicalDeviceTests(unittest.TestCase):
    def setUp(self):
        self.values = {
            "getprop ro.serialno": SERIAL,
            "getprop ro.build.fingerprint": "example/research/phone",
            "getprop ro.build.version.sdk": "34",
            "getprop ro.build.version.release": "14",
            "getprop ro.product.cpu.abi": "arm64-v8a",
            "getprop ro.product.cpu.abilist": "arm64-v8a",
            "getprop sys.boot_completed": "1",
            "id -u": "2000",
            "su -c 'id -u'": "0",
        }
        self.devices = {"status": "ok", "output": f"List of devices attached\n{SERIAL}\tdevice\n"}
        with patch("auditor.device.find_adb", return_value="adb"):
            self.device = PhysicalDevice(SERIAL, "adb")

    def verify(self):
        with (
            patch("auditor.physical_device.probe", return_value=self.devices),
            patch.object(self.device, "shell", side_effect=lambda name, **_: self.values.get(name, "")),
        ):
            return self.device.verify()

    @patch("auditor.physical_device.Device.__init__", return_value=None)
    def test_emulator_serial_rejected(self, constructor):
        with self.assertRaises(AuditError):
            PhysicalDevice("emulator-5556")
        constructor.assert_not_called()

    def test_verified_su_and_adb_root(self):
        self.assertEqual(self.verify()["root_mechanism"], "su")
        self.values["id -u"] = "0"
        self.assertEqual(self.verify()["root_mechanism"], "adb_shell_root")

    def test_unsupported_architecture_root_and_virtual_device(self):
        for command, value, message in (
            ("getprop ro.product.cpu.abi", "x86_64", "ARM64"),
            ("su -c 'id -u'", "", "Existing root"),
            ("getprop ro.boot.qemu", "1", "virtual device"),
        ):
            with self.subTest(command=command), patch.dict(self.values, {command: value}):
                with self.assertRaisesRegex(AuditError, message):
                    self.verify()

    def test_unauthorized_and_disconnected_device(self):
        for entry in ("USB123 unauthorized", ""):
            self.devices["output"] = "List of devices attached\n" + entry
            with self.assertRaisesRegex(AuditError, "unavailable or unauthorized"):
                self.verify()

    def test_incompatible_frida_is_rejected(self):
        with patch.object(self.device, "root_shell", return_value="1.0"):
            with self.assertRaisesRegex(AuditError, "incompatible"):
                self.device.verify_collectors()

    def test_active_capture_reports_device_disconnection(self):
        with patch.object(self.device, "text", side_effect=AuditError("device offline")):
            with self.assertRaisesRegex(AuditError, "became unreachable"):
                self.device.check_observation_connection()

    @patch("auditor.physical_device.probe", return_value={"status": "timeout"})
    def test_frida_connection_failure_is_bounded_and_reported(self, probe_result):
        with (
            patch.object(self.device, "root_shell", return_value="17.24.3"),
            patch.object(self.device, "verify_server_process"),
        ):
            with self.assertRaisesRegex(AuditError, "could not enumerate"):
                self.device.verify_collectors()
        self.assertEqual(probe_result.call_args.kwargs["timeout"], 12)
